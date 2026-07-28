import {
  CNAME_RULES,
  IP_RULES,
  MX_RULES,
  NS_RULES,
  TXT_RULES,
  detectionsFromRules,
  mergeTechnologies,
  technologyFromEvidence,
} from "./catalog";
import {
  detectProviderTechnologies,
  providerRecognizesObservation,
  type ProviderObservation,
} from "./provider-registry";
import { DnsClient, mapWithConcurrency, type DnsClientOptions } from "./dns";
import {
  DNS_BRUTE_STAGE_IDS,
  type ApiEndpointEvidence,
  type ApiSchemaAnalysisSummary,
  type AsnRecord,
  type CertificateRecord,
  type DetectedTechnology,
  type DiscoveredHost,
  type DnsQueryResult,
  type HistoricalUrl,
  type JavaScriptAnalysisSummary,
  type PackageRecord,
  type PathProbeRecord,
  type PublicIntelligence,
  type PublicWebProfile,
  type ReconStageId,
  type ReconStageResult,
  type Severity,
  type SpiderRetrievalSummary,
  type TechnologyEvidence,
  type UnknownFingerprint,
  type VulnerabilityRecord,
  type WebNetworkRequestEvidence,
  type WebsiteScanReport,
  type WhoisRecord,
} from "./types";
import {
  apiEndpointUrls,
  discoverApiSchemaUrls,
  discoverApiSurfaceFromHtml,
  discoverApiSurfaceFromJavaScript,
  discoverApiSurfaceFromOpenApi,
  discoverApiSurfaceFromSourceMap,
  legacyApiSurface,
  mergeApiSurface,
} from "./api-discovery";
import { DNS_BRUTE_LABELS } from "./wordlist";
import {
  decodeBody,
  safeFetchPublic,
  type PublicFetchResult,
} from "@/lib/web/safe-fetch";
import { analyzeWebsiteHtml } from "@/lib/web/scanner";
import { detectWebChallenge } from "@/lib/web/challenge";
import {
  fetchRenderedPage,
  SPIDER_CREDIT_CAP,
  SpiderClientError,
} from "@/lib/spider/client";

const CT_RESOLUTION_LIMIT = 21;
const MAX_API_SCHEMA_BYTES = 1_500_000;
const MAX_API_SCHEMA_DOCUMENTS = 6;
const DNS_BRUTE_STAGE_SIZE = 23;
const MAX_CT_HOSTS = 1_000;
const MAX_JS_BYTES = 500_000;
const MAX_JS_DEPTH = 2;
const MAX_JS_RESOURCES = 16;
const MAX_JS_SOURCE_MAPS = 4;
const MAX_JS_TOTAL_BYTES = 2_000_000;
const MAX_REPRESENTATIVE_PAGES = 3;
const MAX_REPRESENTATIVE_PAGE_BYTES = 1_000_000;
const MAX_STAGE_SUBREQUESTS = 48;
const MAX_WAYBACK_URLS = 200;

const SENSITIVE_LABELS = new Set([
  "admin",
  "backup",
  "ci",
  "corp",
  "dev",
  "gitlab",
  "grafana",
  "internal",
  "jenkins",
  "kibana",
  "legacy",
  "qa",
  "staging",
  "test",
  "vault",
  "vpn",
]);

const PATHS = [
  "/.git/config",
  "/.git/HEAD",
  "/.env",
  "/.env.example",
  "/.env.local",
  "/server-status",
  "/server-info",
  "/actuator/health",
  "/actuator/env",
  "/actuator/mappings",
  "/wp-admin/",
  "/wp-login.php",
  "/administrator/",
  "/phpinfo.php",
  "/backup/",
  "/backups/",
  "/dump.sql",
  "/db.sql",
  "/.well-known/security.txt",
  "/.well-known/openid-configuration",
  "/.well-known/apple-app-site-association",
  "/.well-known/assetlinks.json",
  "/api/",
  "/api/v1/",
  "/api/v2/",
  "/api/docs",
  "/api/swagger.json",
  "/api/openapi.json",
  "/api-docs",
  "/graphql",
  "/admin/",
  "/manage/",
  "/console/",
  "/config.json",
  "/config.yaml",
  "/config.yml",
  "/package.json",
  "/composer.json",
  "/Gemfile.lock",
  "/crossdomain.xml",
  "/clientaccesspolicy.xml",
  "/humans.txt",
  "/swagger-ui/",
  "/swagger.json",
  "/swagger/v1/swagger.json",
  "/v3/api-docs",
  "/openapi.json",
  "/robots.txt",
  "/sitemap.xml",
  "/.well-known/change-password",
] as const;

type CtEntry = {
  common_name?: unknown;
  entry_timestamp?: unknown;
  name_value?: unknown;
  not_before?: unknown;
};

type IntelligenceOptions = DnsClientOptions & {
  priorStageResults: Partial<Record<ReconStageId, ReconStageResult>>;
  publicFetcher?: typeof fetch;
  resolveAddresses?: (hostname: string) => Promise<string[]>;
  spiderAllowed?: boolean;
  spiderApiKey?: string | null;
  spiderDailyLimit?: number;
  spiderFetcher?: typeof fetch;
  spiderPrincipalId?: string | null;
  spiderQuotaConsumer?: (
    principalId: string,
    dailyLimit: number,
  ) => Promise<boolean>;
};

export type IntelligenceStageOutcome = {
  dnsObservations: DnsQueryResult[];
  intelligence: Partial<PublicIntelligence>;
  lookupCount: number;
  technologies: DetectedTechnology[];
  warnings: string[];
  website?: WebsiteScanReport | null;
};

export async function runPublicIntelligenceStage(
  domain: string,
  stage: ReconStageId,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  if (stage === "ct") return runCtStage(domain, options);
  if (DNS_BRUTE_STAGE_IDS.includes(stage as (typeof DNS_BRUTE_STAGE_IDS)[number])) {
    return runDnsBruteStage(domain, stage, options);
  }
  if (stage === "asn") return runAsnStage(domain, options);
  if (stage === "tls") return runTlsStage(domain, options);
  if (stage === "spider-render") return runSpiderRenderStage(domain, options);
  if (stage === "web-deep") return runWebDeepStage(domain, options);
  if (stage === "paths-1" || stage === "paths-2") {
    return runPathsStage(domain, stage, options);
  }
  if (stage === "api-schema") return runApiSchemaStage(domain, options);
  if (stage === "js-analysis") return runJsStage(domain, options);
  if (stage === "wayback") return runWaybackStage(domain, options);
  if (stage === "packages") return runPackageStage(domain, options);
  if (stage === "whois") return runWhoisStage(domain, options);
  if (stage === "cve") return runCveStage(options);
  if (stage === "learning") return runLearningStage(domain, options);
  throw new Error(`No public intelligence runner exists for ${stage}.`);
}

async function runSpiderRenderStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const web = emptyWebProfile();
  const direct = options.priorStageResults.website?.website ?? null;
  const checkedAt = new Date().toISOString();
  const baseSummary = (outcome: SpiderRetrievalSummary["outcome"], error: string | null) =>
    ({
      attempted: outcome === "failed" || outcome === "recovered",
      cacheMaxAgeHours: 24,
      checkedAt,
      creditCap: SPIDER_CREDIT_CAP,
      creditsUsed: null,
      error,
      networkRequestCount: 0,
      outcome,
      source: "spider-unblocker",
    }) satisfies SpiderRetrievalSummary;
  const directCoverage = direct?.status === "scanned" ? "direct" : "unavailable";

  if (!direct || direct.status !== "blocked") {
    web.retrieval = {
      challengeProvider: direct?.challengeProvider ?? null,
      challengeReason: direct?.challengeReason ?? null,
      coverage: directCoverage,
      directStatusCode: direct?.statusCode ?? null,
      spider: baseSummary("not-needed", null),
    };
    return outcome(context, { web }, []);
  }

  if (!options.spiderAllowed || !options.spiderPrincipalId) {
    web.retrieval = {
      challengeProvider: direct.challengeProvider ?? null,
      challengeReason: direct.challengeReason ?? null,
      coverage: "blocked",
      directStatusCode: direct.statusCode,
      spider: baseSummary("disabled", "Spider fallback requires an authenticated user."),
    };
    context.warnings.add(
      "Rendered website fallback was not run because this scan had no authenticated quota principal.",
    );
    return outcome(context, { web }, []);
  }

  const apiKey = options.spiderApiKey;
  if (!apiKey) {
    web.retrieval = {
      challengeProvider: direct.challengeProvider ?? null,
      challengeReason: direct.challengeReason ?? null,
      coverage: "blocked",
      directStatusCode: direct.statusCode,
      spider: baseSummary(
        "unconfigured",
        "Spider is not configured in this environment.",
      ),
    };
    context.warnings.add(
      "Direct website coverage was blocked and the Spider fallback is not configured.",
    );
    return outcome(context, { web }, []);
  }

  const dailyLimit = options.spiderDailyLimit ?? 10;
  const allowed = options.spiderQuotaConsumer
    ? await options.spiderQuotaConsumer(options.spiderPrincipalId, dailyLimit)
    : false;
  if (!allowed) {
    web.retrieval = {
      challengeProvider: direct.challengeProvider ?? null,
      challengeReason: direct.challengeReason ?? null,
      coverage: "blocked",
      directStatusCode: direct.statusCode,
      spider: baseSummary(
        "quota-exceeded",
        `The authenticated user reached the ${dailyLimit}-request daily Spider fallback limit.`,
      ),
    };
    context.warnings.add(
      `Spider fallback was skipped because the daily authenticated-user limit of ${dailyLimit} was reached.`,
    );
    return outcome(context, { web }, []);
  }

  try {
    const rendered = await fetchRenderedPage(`https://${domain}/`, {
      apiKey,
      fetcher: options.spiderFetcher ?? options.publicFetcher,
    });
    const renderedChallenge = detectWebChallenge({
      body: rendered.html,
      headers: rendered.headers,
      statusCode: rendered.statusCode,
    });
    if (renderedChallenge.detected) {
      throw new SpiderClientError(
        `Spider still received ${renderedChallenge.reason ?? "a browser challenge"}`,
      );
    }
    const analyzed = analyzeWebsiteHtml(
      rendered.html,
      rendered.finalUrl,
      rendered.headers,
    );
    const observedAt = rendered.summary.checkedAt;
    const networkApiSurface = apiSurfaceFromNetwork(
      rendered.networkRequests,
      observedAt,
    );
    web.scannedPages = [rendered.finalUrl];
    web.headers = securityHeaders(rendered.headers);
    web.scriptSources = unique([
      ...extractAttributeUrls(
        rendered.html,
        "script",
        "src",
        rendered.finalUrl,
        300,
      ),
      ...rendered.networkRequests
        .filter((request) => request.resourceType?.toLowerCase() === "script")
        .map((request) => request.urlTemplate),
    ]).slice(0, 300);
    web.apiSurface = mergeApiSurface(
      discoverApiSurfaceFromHtml(rendered.html, {
        domain,
        observedAt,
        pageUrl: rendered.finalUrl,
      }),
      networkApiSurface,
    ).slice(0, 250);
    web.apiEndpoints = apiEndpointUrls(web.apiSurface);
    web.apiSchemaUrls = discoverApiSchemaUrls(
      rendered.html,
      rendered.finalUrl,
      domain,
    );
    web.analyticsIds = extractAnalyticsIds(rendered.html);
    web.hreflangs = extractHreflangs(rendered.html);
    web.metadata = extractMetadata(rendered.html);
    web.cookieNames = unique([
      ...rendered.cookieNames,
      ...extractCookieNames(rendered.headers),
    ]);
    web.networkRequests = rendered.networkRequests;
    web.retrieval = {
      challengeProvider: direct.challengeProvider ?? null,
      challengeReason: direct.challengeReason ?? null,
      coverage: "spider-rendered",
      directStatusCode: direct.statusCode,
      spider: rendered.summary,
    };

    const providerObservations: ProviderObservation[] = [
      ...web.scriptSources.map((value) => ({
        query: `Spider rendered ${rendered.finalUrl}`,
        recordType: "HTML" as const,
        signal: "script-src" as const,
        value,
      })),
      ...rendered.networkRequests.map((request) => ({
        query: `${request.method} ${request.urlTemplate}`,
        recordType: "API" as const,
        signal: "embedded-resource" as const,
        value: request.urlTemplate,
      })),
      ...web.cookieNames.map((value) => ({
        query: `Spider rendered ${rendered.finalUrl}`,
        recordType: "HTTP" as const,
        signal: "cookie" as const,
        value,
      })),
    ];
    const technologies = mergeTechnologies(
      analyzed.technologies,
      detectProviderTechnologies(providerObservations),
      analyzeSecurityHeaders(domain, rendered.headers),
      analyzeCookies(domain, rendered.headers),
      analyzePassiveWaf(domain, rendered.headers),
      analyzeMetadata(domain, rendered.html),
    );
    const bytesRead = new TextEncoder().encode(rendered.html).byteLength;
    context.warnings.add(
      `Direct website access was blocked; Spider recovered one rendered page with a hard cap of ${SPIDER_CREDIT_CAP} credits.`,
    );
    return {
      ...outcome(context, { web }, technologies),
      website: {
        bytesRead,
        challengeProvider: null,
        challengeReason: null,
        contentType: rendered.headers.get("content-type") ?? "text/html",
        embeddedResourceCount: analyzed.report.embeddedResourceCount,
        error: null,
        finalUrl: rendered.finalUrl,
        inlineScriptCount: analyzed.report.inlineScriptCount,
        pageTitle: rendered.pageTitle ?? analyzed.report.pageTitle,
        redirects: direct.redirects,
        requestedUrl: direct.requestedUrl,
        scannedAt: observedAt,
        scriptSourceCount: analyzed.report.scriptSourceCount,
        source: "spider-rendered",
        status: "scanned",
        statusCode: rendered.statusCode,
      },
    };
  } catch (error) {
    const message = errorMessage(error);
    web.retrieval = {
      challengeProvider: direct.challengeProvider ?? null,
      challengeReason: direct.challengeReason ?? null,
      coverage: "blocked",
      directStatusCode: direct.statusCode,
      spider: baseSummary("failed", message),
    };
    context.warnings.add(`Spider rendered fallback: ${message}`);
    return outcome(context, { web }, []);
  }
}

async function runCtStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const queryUrl = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
  try {
    // crt.sh has no formal SLA and commonly returns 502/504. One retry is
    // enough to avoid multiplying load on the community service.
    const payload = await fetchJsonWithRetry<CtEntry[]>(queryUrl, context, 1);
    const timeline = new Map<string, { first: string | null; last: string | null }>();
    for (const entry of Array.isArray(payload) ? payload : []) {
      const timestamp = stringValue(entry.entry_timestamp) ?? stringValue(entry.not_before);
      const names = [
        stringValue(entry.common_name),
        stringValue(entry.name_value),
      ].flatMap((value) => value?.split(/\s+/) ?? []);
      for (const rawName of names) {
        const hostname = normalizeDiscoveredHostname(rawName, domain);
        if (!hostname || hostname === domain) continue;
        const current = timeline.get(hostname) ?? { first: null, last: null };
        if (timestamp && (!current.first || timestamp < current.first)) current.first = timestamp;
        if (timestamp && (!current.last || timestamp > current.last)) current.last = timestamp;
        timeline.set(hostname, current);
      }
    }

    const allHosts = [...timeline.keys()].sort((left, right) => {
      const sensitiveDelta = Number(isSensitiveHostname(right)) - Number(isSensitiveHostname(left));
      return sensitiveDelta || left.localeCompare(right);
    });
    if (allHosts.length > MAX_CT_HOSTS) {
      context.warnings.add(
        `Certificate Transparency returned ${allHosts.length} hosts; the stored stage snapshot was capped at ${MAX_CT_HOSTS}.`,
      );
    }
    const storedHosts = allHosts.slice(0, MAX_CT_HOSTS);
    const resolved = await mapWithConcurrency(
      storedHosts.slice(0, CT_RESOLUTION_LIMIT),
      6,
      (hostname) => resolveHost(hostname, context.client),
    );
    const resolvedByHost = new Map(resolved.map((item) => [item.hostname, item]));
    const hosts = storedHosts.map((hostname) => {
      const answer = resolvedByHost.get(hostname);
      const time = timeline.get(hostname);
      return {
        addresses: answer?.addresses ?? [],
        cname: answer?.cname ?? null,
        firstSeen: time?.first ?? null,
        hostname,
        lastSeen: time?.last ?? null,
        sensitive: isSensitiveHostname(hostname),
        source: "ct",
      } satisfies DiscoveredHost;
    });
    const technologies = mergeTechnologies(
      fingerprintHosts(resolved, "ct"),
      hosts
        .filter((host) => host.sensitive)
        .map((host) =>
          hostFinding(
            host,
            "ct",
            "Certificate Transparency published a certificate name that resembles a non-production, administrative, or internal service.",
          ),
        ),
    );
    return outcome(context, { subdomains: hosts }, technologies);
  } catch (error) {
    context.warnings.add(`Certificate Transparency: ${errorMessage(error)}`);
    return outcome(context, { subdomains: [] }, []);
  }
}

async function runDnsBruteStage(
  domain: string,
  stage: ReconStageId,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const stageIndex = DNS_BRUTE_STAGE_IDS.indexOf(
    stage as (typeof DNS_BRUTE_STAGE_IDS)[number],
  );
  const labels = DNS_BRUTE_LABELS.slice(
    stageIndex * DNS_BRUTE_STAGE_SIZE,
    (stageIndex + 1) * DNS_BRUTE_STAGE_SIZE,
  );
  const hosts = await mapWithConcurrency(labels, 6, async (label) => {
    return resolveHost(`${label}.${domain}`, context.client);
  });
  const wildcardQueries =
    options.priorStageResults.foundation?.serviceRecords ?? [];
  const wildcardMatches = hosts.filter((host) =>
    matchesWildcardBaseline(host.queries, wildcardQueries),
  );
  const verifiedHosts = hosts.filter(
    (host) => !matchesWildcardBaseline(host.queries, wildcardQueries),
  );
  if (wildcardMatches.length > 0) {
    context.warnings.add(
      `Suppressed ${wildcardMatches.length} DNS names that only matched the domain's wildcard DNS baseline.`,
    );
  }
  const discovered = verifiedHosts
    .filter((host) => host.addresses.length > 0 || host.cname)
    .map(
      (host) =>
        ({
          addresses: host.addresses,
          cname: host.cname,
          firstSeen: null,
          hostname: host.hostname,
          lastSeen: null,
          sensitive: isSensitiveHostname(host.hostname),
          source: "dns-brute",
        }) satisfies DiscoveredHost,
    );
  const technologies = mergeTechnologies(
    fingerprintHosts(verifiedHosts, "dns-brute"),
    discovered
      .filter((host) => host.sensitive)
      .map((host) =>
        hostFinding(
          host,
          "dns-brute",
          "A live public DNS name matches a sensitive infrastructure naming convention.",
        ),
      ),
  );
  return outcome(context, { subdomains: discovered }, technologies);
}

function matchesWildcardBaseline(
  hostQueries: DnsQueryResult[],
  wildcardQueries: DnsQueryResult[],
): boolean {
  const wildcardAnswers = new Set(
    wildcardQueries.flatMap((query) =>
      query.records
        .filter(isHostAddressRecord)
        .map((record) => `${record.type}:${record.data.toLowerCase()}`),
    ),
  );
  if (wildcardAnswers.size === 0) return false;

  const hostAnswers = hostQueries.flatMap((query) =>
    query.records
      .filter(isHostAddressRecord)
      .map((record) => `${record.type}:${record.data.toLowerCase()}`),
  );
  return (
    hostAnswers.length > 0 &&
    hostAnswers.every((answer) => wildcardAnswers.has(answer))
  );
}

function isHostAddressRecord(record: {
  type: string;
}): boolean {
  return (
    record.type === "A" ||
    record.type === "AAAA" ||
    record.type === "CNAME"
  );
}

async function runAsnStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const ips = uniqueFoundationIps(options.priorStageResults).slice(0, 8);
  const records: AsnRecord[] = [];
  const technologies: DetectedTechnology[] = [];

  for (const ip of ips) {
    try {
      // RIPE Stat is a public, rate-limited community API. Results are fetched
      // sequentially and bounded to eight source addresses per scan.
      const networkInfo = await fetchJsonWithRetry<unknown>(
        `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`,
        context,
        1,
      );
      const networkData = objectValue(objectValue(networkInfo)?.data);
      const asns = stringArray(networkData?.asns);
      const prefix = stringValue(networkData?.prefix) ?? ip;
      const rdap = await fetchJsonWithRetry<unknown>(
        `https://rdap.org/ip/${encodeURIComponent(ip)}`,
        context,
        1,
      );
      const rdapObject = objectValue(rdap);
      const orgName =
        stringValue(rdapObject?.name) ??
        stringValue(rdapObject?.handle) ??
        "Unknown network";
      for (const asn of asns.length > 0 ? asns : ["unknown"]) {
        const record: AsnRecord = {
          asn: asn.toUpperCase().startsWith("AS") ? asn.toUpperCase() : `AS${asn}`,
          classification: classifyNetwork(orgName),
          orgName,
          prefix,
          sourceIp: ip,
        };
        records.push(record);
        technologies.push(
          technologyFromEvidence(
            {
              category: "Cloud & infrastructure",
              description: `${record.orgName} announces the network containing a public address used by ${domain}.`,
              hasLogin: null,
              homepage: null,
              id: `asn-${slug(record.asn)}`,
              name: `${record.asn} · ${record.orgName}`,
            },
            evidence({
              confidence: record.classification === "unknown" ? "indicative" : "strong",
              match: record.asn,
              meaning: `Public routing data maps ${ip} to ${record.prefix} and ${record.orgName}. Shared hosting/CDN networks are not proof of ownership.`,
              query: `RIPE Stat network-info + RDAP for ${ip}`,
              recordType: "RDAP",
              signal: "asn",
              value: `${record.asn} | ${record.prefix} | ${record.orgName}`,
            }),
          ),
        );
      }
    } catch (error) {
      context.warnings.add(`ASN mapping for ${ip}: ${errorMessage(error)}`);
    }
  }

  return outcome(context, { asns: dedupeAsns(records) }, technologies);
}

async function runTlsStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const technologies: DetectedTechnology[] = [];
  const certificates: CertificateRecord[] = [];

  try {
    const head = await fetchResource(`https://${domain}/`, context, {
      maxBytes: 0,
      method: "HEAD",
    });
    const hsts = head.headers.get("strict-transport-security");
    if (!hsts) {
      technologies.push(
        securityFinding(
          "missing-hsts",
          "Missing HSTS",
          "The public HTTPS response does not advertise Strict-Transport-Security.",
          "medium",
          evidence({
            confidence: "confirmed",
            match: "header absent",
            meaning: "Browsers are not instructed to enforce HTTPS for future visits.",
            query: `HEAD https://${domain}/`,
            recordType: "HTTP",
            signal: "tls-config",
            value: "strict-transport-security: absent",
          }),
        ),
      );
    }
    certificates.push({
      expiresAt: null,
      grade: null,
      issuer: null,
      sans: [],
      source: "https",
      subject: domain,
    });
  } catch (error) {
    context.warnings.add(`TLS reachability: ${errorMessage(error)}`);
  }

  try {
    const preload = await fetchJsonWithRetry<unknown>(
      `https://hstspreload.org/api/v2/status?domain=${encodeURIComponent(domain)}`,
      context,
      1,
    );
    const status = stringValue(objectValue(preload)?.status);
    if (status === "preloaded") {
      technologies.push(
        securityFinding(
          "hsts-preloaded",
          "HSTS preload",
          "The domain appears in the public HSTS preload service.",
          "informational",
          evidence({
            confidence: "confirmed",
            match: "preloaded",
            meaning: "Supporting browsers know to use HTTPS before the first connection.",
            query: `https://hstspreload.org/api/v2/status?domain=${domain}`,
            recordType: "API",
            signal: "tls-config",
            value: status,
          }),
        ),
      );
    }
  } catch (error) {
    context.warnings.add(`HSTS preload status: ${errorMessage(error)}`);
  }

  try {
    // fromCache=on prevents SenderStack from initiating a new SSL Labs scan.
    const sslLabs = await fetchJsonWithRetry<unknown>(
      `https://api.ssllabs.com/api/v3/analyze?host=${encodeURIComponent(domain)}&fromCache=on&maxAge=24&all=done`,
      context,
      0,
    );
    const parsed = parseSslLabsCertificate(sslLabs);
    if (parsed) certificates.push(parsed);
  } catch (error) {
    context.warnings.add(
      `SSL Labs cached certificate data was unavailable: ${errorMessage(error)}`,
    );
  }

  return outcome(context, { certificates }, technologies);
}

async function runWebDeepStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const web = emptyWebProfile();
  const priorWeb = combinedWeb(options.priorStageResults);
  const technologies: DetectedTechnology[] = [];
  const observedAt = new Date().toISOString();
  let homepageUrl: string | null = null;
  let homepageLinks: string[] = [];

  try {
    if (priorWeb.retrieval?.coverage === "spider-rendered") {
      throw new DirectHomepageSupersededError();
    }
    const homepage = await fetchResource(`https://${domain}/`, context, {
      headers: { accept: "text/html,application/xhtml+xml" },
      maxBytes: 1_500_000,
    });
    const html = decodeBody(homepage.body);
    const challenge = detectWebChallenge({
      body: html,
      headers: homepage.headers,
      statusCode: homepage.statusCode,
    });
    if (challenge.detected) {
      throw new Error(
        `${challenge.reason ?? "A browser challenge"}; challenge HTML was excluded from deep analysis.`,
      );
    }
    homepageUrl = homepage.finalUrl;
    homepageLinks = extractAttributeUrls(
      html,
      "a",
      "href",
      homepage.finalUrl,
      250,
    );
    web.scannedPages = [homepage.finalUrl];
    web.headers = securityHeaders(homepage.headers);
    web.scriptSources = extractAttributeUrls(html, "script", "src", homepage.finalUrl, 100);
    web.apiSurface = discoverApiSurfaceFromHtml(html, {
      domain,
      observedAt,
      pageUrl: homepage.finalUrl,
    });
    web.apiEndpoints = apiEndpointUrls(web.apiSurface);
    web.apiSchemaUrls = discoverApiSchemaUrls(
      html,
      homepage.finalUrl,
      domain,
    );
    web.analyticsIds = extractAnalyticsIds(html);
    web.hreflangs = extractHreflangs(html);
    web.metadata = extractMetadata(html);
    web.cookieNames = extractCookieNames(homepage.headers);
    technologies.push(
      ...detectProviderTechnologies([
        ...web.scriptSources.map(
          (value) =>
            ({
              query: `GET ${homepage.finalUrl}`,
              recordType: "HTML",
              signal: "script-src",
              value,
            }) satisfies ProviderObservation,
        ),
        ...Object.entries(web.metadata).map(
          ([key, value]) =>
            ({
              query: `meta[${key}] at ${homepage.finalUrl}`,
              recordType: "HTML",
              signal: "metadata",
              value: `${key}: ${value}`,
            }) satisfies ProviderObservation,
        ),
        ...web.cookieNames.map(
          (value) =>
            ({
              query: `GET ${homepage.finalUrl}`,
              recordType: "HTTP",
              signal: "cookie",
              value,
            }) satisfies ProviderObservation,
        ),
      ]),
    );
    technologies.push(...analyzeSecurityHeaders(domain, homepage.headers));
    technologies.push(...analyzeCookies(domain, homepage.headers));
    technologies.push(...analyzePassiveWaf(domain, homepage.headers));
    technologies.push(...analyzeMetadata(domain, html));
  } catch (error) {
    if (!(error instanceof DirectHomepageSupersededError)) {
      context.warnings.add(`Web deep analysis: ${errorMessage(error)}`);
    }
  }

  try {
    const robots = await fetchResource(`https://${domain}/robots.txt`, context, {
      headers: { accept: "text/plain" },
      maxBytes: 250_000,
    });
    const robotsBody = robots.statusCode === 200 ? decodeBody(robots.body) : "";
    if (
      robots.statusCode === 200 &&
      !detectWebChallenge({
        body: robotsBody,
        headers: robots.headers,
        statusCode: robots.statusCode,
      }).detected
    ) {
      const text = robotsBody;
      web.robotsPaths = [
        ...text.matchAll(/^\s*(?:allow|disallow)\s*:\s*(\S+)/gim),
      ]
        .map((match) => match[1])
        .filter(Boolean)
        .slice(0, 250);
      for (const path of web.robotsPaths.filter(isSensitivePath).slice(0, 20)) {
        technologies.push(
          securityFinding(
            `robots-${slug(path)}`,
            `Sensitive robots.txt path`,
            "robots.txt advertises a path whose name suggests administration, backups, internal services, or non-production infrastructure.",
            "low",
            evidence({
              confidence: "indicative",
              match: path,
              meaning: "A robots exclusion is public metadata, not proof the path is reachable or vulnerable.",
              query: `GET https://${domain}/robots.txt`,
              recordType: "FILE",
              signal: "robots",
              value: path,
            }),
          ),
        );
      }
    }
  } catch (error) {
    context.warnings.add(`robots.txt: ${errorMessage(error)}`);
  }

  try {
    const sitemap = await fetchResource(`https://${domain}/sitemap.xml`, context, {
      headers: { accept: "application/xml,text/xml" },
      maxBytes: 1_000_000,
    });
    const sitemapBody = sitemap.statusCode === 200 ? decodeBody(sitemap.body) : "";
    if (
      sitemap.statusCode === 200 &&
      !detectWebChallenge({
        body: sitemapBody,
        headers: sitemap.headers,
        statusCode: sitemap.statusCode,
      }).detected
    ) {
      web.sitemapUrls = [...sitemapBody.matchAll(/<loc>\s*([^<]+)\s*<\/loc>/gi)]
        .map((match) => decodeXml(match[1]))
        .filter((url) => url.startsWith("https://"))
        .slice(0, 500);
    }
  } catch (error) {
    context.warnings.add(`sitemap.xml: ${errorMessage(error)}`);
  }

  if (homepageUrl) {
    const pageUrls = selectRepresentativePageUrls(
      [...web.sitemapUrls, ...homepageLinks],
      domain,
      homepageUrl,
      MAX_REPRESENTATIVE_PAGES,
    );
    for (const pageUrl of pageUrls) {
      try {
        const page = await fetchResource(pageUrl, context, {
          headers: { accept: "text/html,application/xhtml+xml" },
          maxBytes: MAX_REPRESENTATIVE_PAGE_BYTES,
        });
        if (
          page.statusCode < 200 ||
          page.statusCode >= 400 ||
          !isAllowedPageHost(page.finalUrl, domain, homepageUrl)
        ) {
          continue;
        }
        const html = decodeBody(page.body);
        if (!looksLikeHtmlDocument(html, page.headers)) continue;

        web.scannedPages = unique([
          ...(web.scannedPages ?? []),
          page.finalUrl,
        ]);
        web.scriptSources = unique([
          ...web.scriptSources,
          ...extractAttributeUrls(
            html,
            "script",
            "src",
            page.finalUrl,
            100,
          ),
        ]).slice(0, 300);
        web.apiSurface = mergeApiSurface(
          web.apiSurface ?? [],
          discoverApiSurfaceFromHtml(html, {
            domain,
            observedAt,
            pageUrl: page.finalUrl,
          }),
        ).slice(0, 250);
        web.apiEndpoints = apiEndpointUrls(web.apiSurface);
        web.apiSchemaUrls = unique([
          ...(web.apiSchemaUrls ?? []),
          ...discoverApiSchemaUrls(html, page.finalUrl, domain),
        ]).slice(0, 24);
        web.analyticsIds = unique([
          ...web.analyticsIds,
          ...extractAnalyticsIds(html),
        ]).slice(0, 100);
        web.hreflangs = unique([
          ...web.hreflangs,
          ...extractHreflangs(html),
        ]).slice(0, 100);

        const cookieNames = extractCookieNames(page.headers);
        web.cookieNames = unique([...web.cookieNames, ...cookieNames]);
        technologies.push(
          ...analyzeWebsiteHtml(html, page.finalUrl, page.headers).technologies,
          ...detectProviderTechnologies(
            cookieNames.map(
              (value) =>
                ({
                  query: `GET ${page.finalUrl}`,
                  recordType: "HTTP",
                  signal: "cookie",
                  value,
                }) satisfies ProviderObservation,
            ),
          ),
        );
      } catch (error) {
        context.warnings.add(
          `Representative page ${pageUrl}: ${errorMessage(error)}`,
        );
      }
    }
  }

  try {
    const favicon = await fetchResource(`https://${domain}/favicon.ico`, context, {
      headers: { accept: "image/*" },
      maxBytes: 200_000,
    });
    if (favicon.statusCode === 200 && favicon.body.byteLength > 0) {
      web.faviconHash = shodanFaviconHash(favicon.body);
      technologies.push(
        technologyFromEvidence(
          {
            category: "Cloud & infrastructure",
            description: "A Shodan-compatible favicon fingerprint was calculated locally.",
            hasLogin: null,
            homepage: null,
            id: `favicon-${web.faviconHash}`,
            name: `Favicon fingerprint ${web.faviconHash}`,
          },
          evidence({
            confidence: "confirmed",
            match: String(web.faviconHash),
            meaning: "The hash can correlate matching assets inside SenderStack's own accumulated dataset; no paid reverse-search service is used.",
            query: `GET https://${domain}/favicon.ico`,
            recordType: "FILE",
            signal: "favicon-hash",
            value: String(web.faviconHash),
          }),
        ),
      );
    }
  } catch (error) {
    context.warnings.add(`favicon: ${errorMessage(error)}`);
  }

  return outcome(context, { web }, technologies);
}

async function runPathsStage(
  domain: string,
  stage: "paths-1" | "paths-2",
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const half = Math.ceil(PATHS.length / 2);
  const paths = stage === "paths-1" ? PATHS.slice(0, half) : PATHS.slice(half);
  const baselinePath = `/senderstack-not-found-${stableToken(domain)}`;
  let baseline: PublicFetchResult | null = null;
  try {
    baseline = await fetchResource(`https://${domain}${baselinePath}`, context, {
      maxBytes: 0,
      method: "HEAD",
    });
  } catch (error) {
    context.warnings.add(`Error-page baseline: ${errorMessage(error)}`);
  }
  if (baseline && [403, 429, 503].includes(baseline.statusCode)) {
    context.warnings.add(
      `Public path probes were skipped because the random-path baseline returned HTTP ${baseline.statusCode}; individual path results would not be trustworthy.`,
    );
    const web = combinedWeb(options.priorStageResults);
    return outcome(context, { web }, []);
  }

  const probes = await mapWithConcurrency(paths, 6, async (path) => {
    try {
      const result = await fetchResource(`https://${domain}${path}`, context, {
        maxBytes: 0,
        method: "HEAD",
      });
      if (
        ![200, 401, 403].includes(result.statusCode) ||
        sameHeadSignature(result, baseline)
      ) {
        return null;
      }
      return {
        contentType: result.headers.get("content-type"),
        path,
        statusCode: result.statusCode,
      } satisfies PathProbeRecord;
    } catch (error) {
      context.warnings.add(`${path}: ${errorMessage(error)}`);
      return null;
    }
  });
  const records = probes.filter(
    (probe): probe is NonNullable<(typeof probes)[number]> => probe !== null,
  );
  const technologies = records.map((record) => pathFinding(domain, record));
  const web = combinedWeb(options.priorStageResults);
  return outcome(
    context,
    { web: { ...web, paths: [...web.paths, ...records] } },
    technologies,
  );
}

async function runApiSchemaStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const web = combinedWeb(options.priorStageResults);
  const observedAt = new Date().toISOString();
  const queue = unique([
    ...(web.apiSchemaUrls ?? []),
    ...web.paths
      .filter((path) => isApiDocumentationPath(path.path))
      .map((path) => `https://${domain}${path.path}`),
  ]);
  const queued = new Set(queue);
  const attempted = new Set<string>();
  const parsedDocumentUrls: string[] = [];
  let schemaSurface: ApiEndpointEvidence[] = [];

  while (
    queue.length > 0 &&
    attempted.size < MAX_API_SCHEMA_DOCUMENTS &&
    context.remainingSubrequests() > 0
  ) {
    const candidate = queue.shift();
    if (!candidate || attempted.has(candidate)) continue;
    attempted.add(candidate);
    try {
      const result = await fetchResource(candidate, context, {
        headers: {
          accept:
            "application/json,application/yaml,text/yaml,text/html;q=0.5,*/*;q=0.1",
        },
        maxBytes: MAX_API_SCHEMA_BYTES,
      });
      if (
        result.statusCode < 200 ||
        result.statusCode >= 300 ||
        result.body.byteLength === 0
      ) {
        continue;
      }
      const body = decodeBody(result.body);
      for (const discovered of discoverApiSchemaUrls(
        body,
        result.finalUrl,
        domain,
      )) {
        if (queued.has(discovered)) continue;
        queued.add(discovered);
        queue.push(discovered);
      }
      const discoveredSurface = discoverApiSurfaceFromOpenApi(body, {
        domain,
        observedAt,
        sourceUrl: result.finalUrl,
      });
      if (discoveredSurface.length > 0) {
        parsedDocumentUrls.push(result.finalUrl);
        schemaSurface = mergeApiSurface(
          schemaSurface,
          discoveredSurface,
        ).slice(0, 250);
      }
    } catch (error) {
      context.warnings.add(
        `API schema ${candidate}: ${errorMessage(error)}`,
      );
    }
  }

  const apiSurface = mergeApiSurface(
    web.apiSurface ??
      legacyApiSurface(web.apiEndpoints, domain, observedAt),
    schemaSurface,
  ).slice(0, 250);
  const apiSchemaAnalysis: ApiSchemaAnalysisSummary = {
    attemptedDocumentCount: attempted.size,
    discoveredDocumentCount: queued.size,
    documentUrls: [...attempted],
    endpointCount: schemaSurface.length,
    parsedDocumentCount: unique(parsedDocumentUrls).length,
    truncated: queue.length > 0,
  };

  return outcome(
    context,
    {
      web: {
        ...web,
        apiEndpoints: apiEndpointUrls(apiSurface),
        apiSchemaAnalysis,
        apiSchemaUrls: [...queued].slice(0, 24),
        apiSurface,
      },
    },
    [],
  );
}

async function runJsStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const web = combinedWeb(options.priorStageResults);
  const technologies: DetectedTechnology[] = [];
  const observedAt = new Date().toISOString();
  const pageUrl = web.scannedPages?.[0] ?? `https://${domain}/`;
  const apiSchemaUrls = new Set(web.apiSchemaUrls ?? []);
  let apiSurface = mergeApiSurface(
    web.apiSurface ??
      legacyApiSurface(web.apiEndpoints, domain, observedAt),
  );
  const analyticsIds = new Set(web.analyticsIds);
  const entryScripts = prioritizeScriptUrls(web.scriptSources, domain);
  const queue = entryScripts.map((url) => ({ depth: 0, url }));
  const queued = new Set(entryScripts);
  const attempted = new Set<string>();
  const discoveredImports = new Set<string>();
  const scannedUrls: string[] = [];
  let bytesInspected = 0;
  let fetchedScriptCount = 0;
  let maxDepthReached = 0;
  let sourceMapAttempts = 0;
  let sourceMapCount = 0;
  let truncated = false;

  while (
    queue.length > 0 &&
    attempted.size < MAX_JS_RESOURCES &&
    bytesInspected < MAX_JS_TOTAL_BYTES &&
    context.remainingSubrequests() > 0
  ) {
    queue.sort(
      (left, right) =>
        scriptPriority(right.url, domain) -
          scriptPriority(left.url, domain) ||
        left.depth - right.depth ||
        left.url.localeCompare(right.url),
    );
    const candidate = queue.shift();
    if (!candidate || attempted.has(candidate.url)) continue;
    attempted.add(candidate.url);
    try {
      const remainingBytes = MAX_JS_TOTAL_BYTES - bytesInspected;
      const script = await fetchResource(candidate.url, context, {
        headers: { accept: "application/javascript,text/javascript,*/*;q=0.1" },
        maxBytes: Math.min(MAX_JS_BYTES, remainingBytes),
      });
      if (
        script.statusCode < 200 ||
        script.statusCode >= 300 ||
        script.body.byteLength === 0
      ) {
        continue;
      }
      const body = decodeBody(script.body);
      bytesInspected += script.body.byteLength;
      fetchedScriptCount += 1;
      maxDepthReached = Math.max(maxDepthReached, candidate.depth);
      scannedUrls.push(script.finalUrl);
      if (script.truncated) truncated = true;
      for (const schemaUrl of discoverApiSchemaUrls(body, pageUrl, domain)) {
        apiSchemaUrls.add(schemaUrl);
      }
      apiSurface = mergeApiSurface(
        apiSurface,
        discoverApiSurfaceFromJavaScript(body, {
          domain,
          observedAt,
          pageUrl,
          sourceType: "javascript",
          sourceUrl: script.finalUrl,
        }),
      ).slice(0, 250);
      for (const id of extractAnalyticsIds(body)) analyticsIds.add(id);
      technologies.push(...analyzeJsBody(script.finalUrl, body));

      if (candidate.depth < MAX_JS_DEPTH) {
        for (const importedUrl of extractJavaScriptImports(
          body,
          script.finalUrl,
        )) {
          discoveredImports.add(importedUrl);
          if (attempted.has(importedUrl) || queued.has(importedUrl)) continue;
          queue.push({ depth: candidate.depth + 1, url: importedUrl });
          queued.add(importedUrl);
        }
      }

      const sourceMap = body.match(/[#@]\s*sourceMappingURL=([^\s*]+)/i)?.[1];
      if (
        sourceMap &&
        sourceMapAttempts < MAX_JS_SOURCE_MAPS &&
        context.remainingSubrequests() > 0
      ) {
        const mapUrl = normalizeScriptUrl(sourceMap, script.finalUrl);
        if (!mapUrl) continue;
        sourceMapAttempts += 1;
        try {
          const map = await fetchResource(mapUrl, context, {
            headers: { accept: "application/json,*/*;q=0.1" },
            maxBytes: MAX_JS_BYTES,
          });
          if (map.statusCode === 200 && map.body.byteLength > 0) {
            const mapBody = decodeBody(map.body);
            sourceMapCount += 1;
            for (const schemaUrl of discoverApiSchemaUrls(
              mapBody,
              pageUrl,
              domain,
            )) {
              apiSchemaUrls.add(schemaUrl);
            }
            apiSurface = mergeApiSurface(
              apiSurface,
              discoverApiSurfaceFromSourceMap(mapBody, {
                domain,
                observedAt,
                pageUrl,
                sourceMapUrl: map.finalUrl,
              }),
            ).slice(0, 250);
            technologies.push(
              securityFinding(
                `source-map-${slug(new URL(mapUrl).pathname)}`,
                "Public JavaScript source map",
                "A deployed JavaScript bundle references a publicly downloadable source map.",
                "high",
                evidence({
                  confidence: "confirmed",
                  match: sourceMap,
                  meaning: "Source maps can reveal original source paths, internal service names, and implementation details.",
                  query: `GET ${mapUrl}`,
                  recordType: "FILE",
                  signal: "source-map",
                  value: mapUrl,
                }),
              ),
            );
          }
        } catch (error) {
          context.warnings.add(`Source map ${mapUrl}: ${errorMessage(error)}`);
        }
      }
    } catch (error) {
      context.warnings.add(
        `JavaScript ${candidate.url}: ${errorMessage(error)}`,
      );
      if (context.remainingSubrequests() === 0) {
        truncated = true;
        break;
      }
    }
  }

  if (
    queue.length > 0 ||
    attempted.size >= MAX_JS_RESOURCES ||
    bytesInspected >= MAX_JS_TOTAL_BYTES ||
    context.remainingSubrequests() === 0
  ) {
    truncated = true;
  }
  const jsAnalysis: JavaScriptAnalysisSummary = {
    attemptedScriptCount: attempted.size,
    bytesInspected,
    discoveredImportCount: discoveredImports.size,
    entryScriptCount: entryScripts.length,
    fetchedScriptCount,
    maxDepthReached,
    resourceLimit: MAX_JS_RESOURCES,
    scannedUrls: unique(scannedUrls),
    sourceMapCount,
    truncated,
  };

  return outcome(
    context,
    {
      web: {
        ...web,
        analyticsIds: [...analyticsIds].slice(0, 100),
        apiEndpoints: apiEndpointUrls(apiSurface),
        apiSchemaUrls: [...apiSchemaUrls].slice(0, 24),
        apiSurface,
        jsAnalysis,
      },
    },
    technologies,
  );
}

async function runWaybackStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const url =
    `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}%2F*&output=json` +
    `&fl=original,timestamp,statuscode&filter=statuscode:200&collapse=urlkey&limit=${MAX_WAYBACK_URLS}`;
  try {
    // CDX is a free public service. One bounded query is made per scan.
    const payload = await fetchJsonWithRetry<unknown>(url, context, 1);
    const rows = Array.isArray(payload) ? payload.slice(1) : [];
    const grouped = new Map<string, HistoricalUrl>();
    for (const row of rows) {
      if (!Array.isArray(row)) continue;
      const original = stringValue(row[0]);
      const timestamp = waybackTimestamp(stringValue(row[1]));
      const statusCode = numberValue(row[2]);
      if (!original || !isUrlForDomain(original, domain)) continue;
      const current = grouped.get(original);
      grouped.set(original, {
        firstSeen:
          !current?.firstSeen || (timestamp && timestamp < current.firstSeen)
            ? timestamp
            : current.firstSeen,
        lastSeen:
          !current?.lastSeen || (timestamp && timestamp > current.lastSeen)
            ? timestamp
            : current.lastSeen,
        statusCode,
        url: original,
      });
    }
    const historicalUrls = [...grouped.values()];
    const technologies = historicalUrls
      .filter((item) => isSensitivePath(new URL(item.url).pathname))
      .slice(0, 20)
      .map((item) =>
        securityFinding(
          `historical-${slug(new URL(item.url).pathname)}`,
          "Sensitive historical URL",
          "The public web archive contains a URL whose path resembles administration, backups, internal services, or configuration.",
          "informational",
          evidence({
            confidence: "indicative",
            match: new URL(item.url).pathname,
            meaning: "Archive history proves the URL was observed, not that it remains live or exposed.",
            query: url,
            recordType: "API",
            signal: "wayback",
            value: item.url,
          }),
        ),
      );
    return outcome(context, { historicalUrls }, technologies);
  } catch (error) {
    context.warnings.add(`Wayback Machine: ${errorMessage(error)}`);
    return outcome(context, { historicalUrls: [] }, []);
  }
}

async function runPackageStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const namespace = domain.split(".")[0];
  if (namespace.length < 4) {
    context.warnings.add("Package discovery skipped because the domain label is too short for an evidence-safe exact match.");
    return outcome(context, { packages: [] }, []);
  }
  const candidates = [
    {
      ecosystem: "npm",
      url: `https://registry.npmjs.org/${encodeURIComponent(namespace)}`,
    },
    {
      ecosystem: "pypi",
      url: `https://pypi.org/pypi/${encodeURIComponent(namespace)}/json`,
    },
    {
      ecosystem: "rubygems",
      url: `https://rubygems.org/api/v1/gems/${encodeURIComponent(namespace)}.json`,
    },
    {
      ecosystem: "docker",
      url: `https://hub.docker.com/v2/repositories/${encodeURIComponent(namespace)}/`,
    },
    {
      ecosystem: "maven",
      url: `https://search.maven.org/solrsearch/select?q=g:%22${encodeURIComponent(domain)}%22&rows=20&wt=json`,
    },
  ] as const;
  const packages: PackageRecord[] = [];
  const technologies: DetectedTechnology[] = [];

  for (const candidate of candidates) {
    try {
      const result = await fetchResource(candidate.url, context, {
        headers: { accept: "application/json" },
        maxBytes: 500_000,
      });
      if (result.statusCode !== 200) continue;
      const body = decodeBody(result.body);
      const matchedNames = packageNamesLinkedToDomain(
        candidate.ecosystem,
        body,
        domain,
        namespace,
      );
      for (const packageName of matchedNames.slice(0, 20)) {
        packages.push({
          ecosystem: candidate.ecosystem,
          name: packageName,
          sourceUrl: candidate.url,
        });
        technologies.push(
          technologyFromEvidence(
            {
              category: "Cloud & infrastructure",
              description: `A public ${candidate.ecosystem} registry record links package metadata to the scanned domain.`,
              hasLogin: null,
              homepage: null,
              id: `${candidate.ecosystem}-package-${slug(packageName)}`,
              name: `${candidate.ecosystem} package · ${packageName}`,
            },
            evidence({
              confidence: "strong",
              match: domain,
              meaning: "A parsed package record contains the exact scanned domain in an ownership-related field; echoed search parameters and name similarity are ignored.",
              query: candidate.url,
              recordType: "API",
              signal: "package-registry",
              value: packageName,
            }),
          ),
        );
      }
    } catch (error) {
      context.warnings.add(`${candidate.ecosystem} registry: ${errorMessage(error)}`);
    }
  }
  return outcome(context, { packages }, technologies);
}

async function runWhoisStage(
  domain: string,
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const query = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  try {
    const payload = objectValue(
      await fetchJsonWithRetry<unknown>(query, context, 1),
    );
    const events = arrayValue(payload?.events).map(objectValue).filter(Boolean);
    const whois: WhoisRecord = {
      createdAt: eventDate(events, "registration"),
      expiresAt: eventDate(events, "expiration"),
      nameServers: arrayValue(payload?.nameservers)
        .map(objectValue)
        .map((item) => stringValue(item?.ldhName))
        .filter((item): item is string => Boolean(item)),
      organization: rdapOrganization(payload),
      registrar: rdapRegistrar(payload),
      updatedAt: eventDate(events, "last changed"),
    };
    const technologies: DetectedTechnology[] = [];
    if (whois.expiresAt) {
      const remaining = new Date(whois.expiresAt).getTime() - Date.now();
      if (remaining < 0) {
        technologies.push(
          securityFinding(
            "expired-domain-registration",
            "Expired domain registration",
            "Public RDAP data reports a registration expiration date in the past.",
            "critical",
            evidence({
              confidence: "confirmed",
              match: whois.expiresAt,
              meaning: "An expired registration can interrupt DNS and create takeover risk.",
              query,
              recordType: "RDAP",
              signal: "whois",
              value: whois.expiresAt,
            }),
          ),
        );
      } else if (remaining < 30 * 24 * 60 * 60 * 1_000) {
        technologies.push(
          securityFinding(
            "domain-registration-expiring",
            "Domain registration expiring soon",
            "Public RDAP data reports an expiration date within 30 days.",
            "medium",
            evidence({
              confidence: "confirmed",
              match: whois.expiresAt,
              meaning: "Renewal should be verified to avoid service interruption.",
              query,
              recordType: "RDAP",
              signal: "whois",
              value: whois.expiresAt,
            }),
          ),
        );
      }
    }
    return outcome(context, { whois }, technologies);
  } catch (error) {
    context.warnings.add(`RDAP domain registration: ${errorMessage(error)}`);
    return outcome(context, { whois: null }, []);
  }
}

async function runCveStage(
  options: IntelligenceOptions,
): Promise<IntelligenceStageOutcome> {
  const context = stageContext(options);
  const versioned = versionedTechnologies(options.priorStageResults).slice(0, 2);
  const vulnerabilities: VulnerabilityRecord[] = [];
  const technologies: DetectedTechnology[] = [];
  if (versioned.length === 0) {
    context.warnings.add("CVE correlation skipped because no evidence-backed software version was observed.");
    return outcome(context, { vulnerabilities }, technologies);
  }

  for (const item of versioned) {
    try {
      // NVD's unauthenticated public limit is intentionally treated as
      // five requests per rolling 30 seconds; SenderStack caps this at two.
      const query =
        `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=` +
        encodeURIComponent(`${item.name} ${item.version}`) +
        "&resultsPerPage=5";
      const payload = objectValue(
        await fetchJsonWithRetry<unknown>(query, context, 1),
      );
      for (const entry of arrayValue(payload?.vulnerabilities).slice(0, 5)) {
        const cve = objectValue(objectValue(entry)?.cve);
        const cveId = stringValue(cve?.id);
        if (!cveId) continue;
        const description = cveDescription(cve);
        const cvssScore = cveScore(cve);
        const record: VulnerabilityRecord = {
          cveId,
          cvssScore,
          description,
          matchedTechnology: `${item.name} ${item.version}`,
        };
        vulnerabilities.push(record);
        technologies.push(
          securityFinding(
            `cve-${slug(cveId)}`,
            cveId,
            description || `NVD returned ${cveId} for the observed software version.`,
            severityFromCvss(cvssScore),
            evidence({
              confidence: "indicative",
              match: `${item.name} ${item.version}`,
              meaning: "Keyword correlation is a lead for validation, not proof the deployed component is vulnerable or reachable.",
              query,
              recordType: "API",
              signal: "cve",
              value: `${cveId}${cvssScore === null ? "" : ` · CVSS ${cvssScore}`}`,
            }),
          ),
        );
      }
    } catch (error) {
      context.warnings.add(`NVD correlation for ${item.name}: ${errorMessage(error)}`);
    }
  }
  return outcome(context, { vulnerabilities }, technologies);
}

function runLearningStage(
  domain: string,
  options: IntelligenceOptions,
): IntelligenceStageOutcome {
  const knownTechnologies = Object.values(options.priorStageResults).flatMap(
    (stage) => stage?.technologies ?? [],
  );
  const knownEvidence = knownTechnologies.flatMap((technology) => technology.evidence);
  const unknown = new Map<string, UnknownFingerprint>();
  const dnsQueries = Object.values(options.priorStageResults).flatMap((stage) => [
    ...(stage?.foundation ?? []),
    ...(stage?.mailRecords ?? []),
    ...(stage?.serviceRecords ?? []),
  ]);

  for (const query of dnsQueries) {
    for (const record of query.records) {
      const type =
        record.type === "CNAME"
          ? "cname-suffix"
          : record.type === "MX"
            ? "mx-suffix"
            : record.type === "NS"
              ? "ns-suffix"
              : record.type === "TXT"
                ? "txt-prefix"
                : null;
      if (!type) continue;
      if (recordIsCatalogued(record.type, query.name, record.data)) {
        continue;
      }
      const value =
        type === "txt-prefix"
          ? record.data.split(/[=:\s]/, 1)[0].slice(0, 80)
          : hostnameSuffix(record.data);
      addUnknown(unknown, {
        fingerprintType: type,
        sample: record.data.slice(0, 240),
        value,
      });
    }
  }

  const web = combinedWeb(options.priorStageResults);
  for (const script of web.scriptSources) {
    let hostname: string;
    try {
      hostname = new URL(script).hostname;
    } catch {
      continue;
    }
    if (hostname === domain || hostname.endsWith(`.${domain}`)) continue;
    if (
      providerRecognizesObservation({
        query: `script[src] at https://${domain}/`,
        recordType: "HTML",
        signal: "script-src",
        value: script,
      })
    ) {
      continue;
    }
    if (
      knownEvidence.some(
        (item) => item.signal === "script-src" && item.value.includes(hostname),
      )
    ) {
      continue;
    }
    addUnknown(unknown, {
      fingerprintType: "script-host",
      sample: script.slice(0, 240),
      value: hostnameSuffix(hostname),
    });
  }
  for (const cookie of web.cookieNames) {
    if (
      providerRecognizesObservation({
        query: `Set-Cookie at https://${domain}/`,
        recordType: "HTTP",
        signal: "cookie",
        value: cookie,
      })
    ) {
      continue;
    }
    if (knownEvidence.some((item) => item.signal === "cookie" && item.match === cookie)) {
      continue;
    }
    addUnknown(unknown, {
      fingerprintType: "cookie-name",
      sample: cookie,
      value: cookie.toLowerCase(),
    });
  }

  return {
    dnsObservations: [],
    intelligence: { unknownFingerprints: [...unknown.values()].slice(0, 500) },
    lookupCount: 0,
    technologies: [],
    warnings: [],
  };
}

type StageContext = {
  client: DnsClient;
  fetcher: typeof fetch;
  remainingSubrequests: () => number;
  resolveAddresses: (hostname: string) => Promise<string[]>;
  warnings: Set<string>;
};

function stageContext(options: IntelligenceOptions): StageContext {
  let subrequestCount = 0;
  const budgetedFetcher = (
    baseFetcher: typeof fetch,
    source: string,
  ): typeof fetch =>
    (async (input: URL | RequestInfo, init?: RequestInit) => {
      if (subrequestCount >= MAX_STAGE_SUBREQUESTS) {
        throw new Error(
          `The ${source} request was skipped because this stage reached its ${MAX_STAGE_SUBREQUESTS}-subrequest safety limit.`,
        );
      }
      subrequestCount += 1;
      return baseFetcher(input, init);
    }) as typeof fetch;
  const client = new DnsClient({
    cacheTtlSeconds: options.cacheTtlSeconds,
    endpoint: options.endpoint,
    fetcher: budgetedFetcher(options.fetcher ?? fetch, "DNS"),
    maxQuestions: options.maxQuestions,
    timeoutMs: options.timeoutMs,
    useSharedCache: options.useSharedCache ?? options.fetcher === undefined,
  });
  const resolveAddresses =
    options.resolveAddresses ??
    (async (hostname: string) => {
      const host = await resolveHost(hostname, client);
      return host.addresses;
    });
  return {
    client,
    fetcher: budgetedFetcher(
      options.publicFetcher ?? fetch,
      "public HTTPS",
    ),
    remainingSubrequests: () =>
      Math.max(0, MAX_STAGE_SUBREQUESTS - subrequestCount),
    resolveAddresses,
    warnings: new Set<string>(),
  };
}

async function fetchResource(
  url: string,
  context: StageContext,
  options: {
    headers?: HeadersInit;
    maxBytes?: number;
    method?: "GET" | "HEAD";
  } = {},
): Promise<PublicFetchResult> {
  return safeFetchPublic(url, {
    fetcher: context.fetcher,
    headers: options.headers,
    maxBytes: options.maxBytes,
    method: options.method,
    resolveAddresses: context.resolveAddresses,
  });
}

async function fetchJsonWithRetry<T>(
  url: string,
  context: StageContext,
  retries: 0 | 1 | 2,
): Promise<T> {
  let lastError: unknown = new Error("Public API request failed.");
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const response = await fetchResource(url, context, {
        headers: { accept: "application/json" },
        maxBytes: 2_000_000,
      });
      if (response.statusCode === 429 || response.statusCode >= 500) {
        throw new Error(`Public source returned HTTP ${response.statusCode}.`);
      }
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw new Error(`Public source returned HTTP ${response.statusCode}.`);
      }
      return JSON.parse(decodeBody(response.body)) as T;
    } catch (error) {
      lastError = error;
      if (attempt < retries) await delay(150 * (attempt + 1));
    }
  }
  throw lastError;
}

async function resolveHost(
  hostname: string,
  client: DnsClient,
): Promise<{
  addresses: string[];
  cname: string | null;
  hostname: string;
  queries: DnsQueryResult[];
}> {
  const [a, aaaa] = await Promise.all([
    client.queryOptional(hostname, "A"),
    client.queryOptional(hostname, "AAAA"),
  ]);
  const records = [...a.records, ...aaaa.records];
  return {
    addresses: [
      ...new Set(
        records
          .filter((record) => record.type === "A" || record.type === "AAAA")
          .map((record) => record.data),
      ),
    ],
    cname:
      records.find((record) => record.type === "CNAME")?.data ?? null,
    hostname,
    queries: [a, aaaa],
  };
}

function fingerprintHosts(
  hosts: Array<{
    addresses: string[];
    cname: string | null;
    hostname: string;
  }>,
  signal: "ct" | "dns-brute",
): DetectedTechnology[] {
  const cnames = hosts.flatMap((host) =>
    host.cname ? [{ query: host.hostname, value: host.cname }] : [],
  );
  const ips = hosts.flatMap((host) =>
    host.addresses.map((value) => ({ query: host.hostname, value })),
  );
  return mergeTechnologies(
    detectionsFromRules(cnames, CNAME_RULES, {
      confidence: "confirmed",
      meaning: "A discovered public hostname aliases to this provider.",
      recordType: "CNAME",
      signal,
      valueKind: "hostname",
    }),
    detectionsFromRules(ips, IP_RULES, {
      confidence: "strong",
      meaning: "A discovered public hostname resolves within a published provider range.",
      recordType: ips.some((item) => item.value.includes(":")) ? "AAAA" : "A",
      signal,
      valueKind: "cidr",
    }),
  );
}

function hostFinding(
  host: DiscoveredHost,
  signal: "ct" | "dns-brute",
  meaning: string,
): DetectedTechnology {
  return securityFinding(
    `sensitive-host-${slug(host.hostname)}`,
    `Sensitive hostname · ${host.hostname}`,
    meaning,
    /(?:^|\.)(?:internal|corp|vault)(?:\.|$)/i.test(host.hostname) ? "high" : "medium",
    evidence({
      confidence: host.addresses.length > 0 || host.cname ? "strong" : "indicative",
      match: host.hostname.split(".")[0],
      meaning,
      query: signal === "ct" ? "crt.sh certificate names" : `A + AAAA ${host.hostname}`,
      recordType: signal === "ct" ? "API" : "A",
      signal,
      value: host.hostname,
    }),
  );
}

function analyzeSecurityHeaders(
  domain: string,
  headers: Headers,
): DetectedTechnology[] {
  const findings: DetectedTechnology[] = [];
  const required: Array<{
    header: string;
    id: string;
    name: string;
    severity: Severity;
  }> = [
    { header: "strict-transport-security", id: "missing-hsts", name: "Missing HSTS", severity: "medium" },
    { header: "content-security-policy", id: "missing-csp", name: "Missing Content Security Policy", severity: "medium" },
    { header: "x-content-type-options", id: "missing-nosniff", name: "Missing X-Content-Type-Options", severity: "low" },
    { header: "x-frame-options", id: "missing-frame-protection", name: "Missing frame protection", severity: "low" },
    { header: "referrer-policy", id: "missing-referrer-policy", name: "Missing Referrer-Policy", severity: "low" },
    { header: "permissions-policy", id: "missing-permissions-policy", name: "Missing Permissions-Policy", severity: "low" },
  ];
  for (const item of required) {
    if (headers.has(item.header)) continue;
    findings.push(
      securityFinding(
        item.id,
        item.name,
        `The initial HTTPS response does not include ${item.header}.`,
        item.severity,
        evidence({
          confidence: "confirmed",
          match: "header absent",
          meaning: `The browser receives no ${item.header} policy from the initial response.`,
          query: `GET https://${domain}/`,
          recordType: "HTTP",
          signal: "header",
          value: `${item.header}: absent`,
        }),
      ),
    );
  }

  const csp = headers.get("content-security-policy")?.toLowerCase();
  if (csp) {
    for (const directive of ["'unsafe-inline'", "'unsafe-eval'", "*"]) {
      if (!csp.includes(directive)) continue;
      findings.push(
        securityFinding(
          `weak-csp-${slug(directive)}`,
          `Weak CSP directive ${directive}`,
          "The published Content Security Policy contains a broadly permissive source directive.",
          directive === "*" ? "medium" : "high",
          evidence({
            confidence: "confirmed",
            match: directive,
            meaning: "This directive reduces the protection provided by CSP; exploitability depends on the application.",
            query: `GET https://${domain}/`,
            recordType: "HTTP",
            signal: "header",
            value: truncate(csp, 500),
          }),
        ),
      );
    }
  }
  return findings;
}

function analyzeCookies(
  domain: string,
  headers: Headers,
): DetectedTechnology[] {
  const cookieHeader = headers.get("set-cookie");
  if (!cookieHeader) return [];
  const cookies = splitSetCookie(cookieHeader);
  const frameworkCookies: Record<string, { id: string; name: string }> = {
    "__cf_bm": { id: "cloudflare", name: "Cloudflare" },
    "jsessionid": { id: "java-session", name: "Java web session" },
    "phpsessid": { id: "php-session", name: "PHP session" },
    ".aspxauth": { id: "aspnet-session", name: "ASP.NET authentication" },
    "connect.sid": { id: "express-session", name: "Express session" },
    "csrftoken": { id: "django-session", name: "Django" },
    "sessionid": { id: "django-session", name: "Django" },
    "_session_id": { id: "rails-session", name: "Ruby on Rails" },
    "laravel_session": { id: "laravel-session", name: "Laravel" },
    "koa:sess": { id: "koa-session", name: "Koa" },
  };
  const technologies: DetectedTechnology[] = [];
  for (const cookie of cookies) {
    const [pair, ...attributes] = cookie.split(";").map((part) => part.trim());
    const name = pair.split("=")[0];
    const lowerName = name.toLowerCase();
    const framework = frameworkCookies[lowerName];
    if (framework) {
      technologies.push(
        technologyFromEvidence(
          {
            category: framework.id === "cloudflare" ? "CDN" : "Web framework",
            description:
              framework.id === "cloudflare"
                ? "Cloudflare was identified from its edge bot-management cookie."
                : `${framework.name} was identified from a framework-specific cookie name.`,
            hasLogin: null,
            homepage: null,
            id: framework.id,
            name: framework.name,
          },
          evidence({
            confidence: "strong",
            match: name,
            meaning:
              framework.id === "cloudflare"
                ? "The __cf_bm cookie is issued by Cloudflare Bot Management."
                : "The cookie name is a common framework default; custom applications can reuse it.",
            query: `GET https://${domain}/`,
            recordType: "HTTP",
            signal: "cookie",
            value: name,
          }),
        ),
      );
    }
    const lowerAttributes = attributes.map((value) => value.toLowerCase());
    for (const missing of [
      !lowerAttributes.includes("secure") ? "Secure" : null,
      !lowerAttributes.includes("httponly") ? "HttpOnly" : null,
      !lowerAttributes.some((value) => value.startsWith("samesite=")) ? "SameSite" : null,
    ].filter((item): item is string => Boolean(item))) {
      technologies.push(
        securityFinding(
          `cookie-${slug(name)}-missing-${missing.toLowerCase()}`,
          `Cookie missing ${missing}`,
          `The ${name} cookie does not advertise the ${missing} attribute.`,
          "medium",
          evidence({
            confidence: "confirmed",
            match: name,
            meaning: `The initial Set-Cookie header lacks ${missing}; application context determines actual impact.`,
            query: `GET https://${domain}/`,
            recordType: "HTTP",
            signal: "cookie",
            value: `${name}; ${attributes.join("; ")}`,
          }),
        ),
      );
    }
  }
  return technologies;
}

function analyzePassiveWaf(
  domain: string,
  headers: Headers,
): DetectedTechnology[] {
  const joined = [...headers.entries()].map(([key, value]) => `${key}: ${value}`).join("\n");
  const rules = [
    { id: "cloudflare-waf", name: "Cloudflare edge/WAF", pattern: /(?:cf-ray|server:\s*cloudflare)/i },
    { id: "akamai-waf", name: "Akamai edge/WAF", pattern: /akamai/i },
    { id: "imperva-waf", name: "Imperva edge/WAF", pattern: /(?:incap_ses|visid_incap|x-iinfo)/i },
    { id: "sucuri-waf", name: "Sucuri WAF", pattern: /(?:x-sucuri-id|sucuri)/i },
  ];
  return rules.flatMap((rule) => {
    const match = joined.match(rule.pattern)?.[0];
    if (!match) return [];
    return [
      securityFinding(
        rule.id,
        rule.name,
        `${rule.name} was identified passively from ordinary response headers.`,
        "informational",
        evidence({
          confidence: "strong",
          match,
          meaning: "Passive header fingerprinting avoids attack payloads; headers can be customized or removed.",
          query: `GET https://${domain}/`,
          recordType: "HTTP",
          signal: "waf",
          value: match,
        }),
      ),
    ];
  });
}

function analyzeMetadata(domain: string, html: string): DetectedTechnology[] {
  const technologies: DetectedTechnology[] = [];
  const jsonLd = [...html.matchAll(/<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi)];
  if (jsonLd.length > 0) {
    technologies.push(
      technologyFromEvidence(
        {
          category: "Search & webmaster",
          description: "The site publishes structured JSON-LD metadata.",
          hasLogin: null,
          homepage: null,
          id: "json-ld",
          name: "JSON-LD structured data",
        },
        evidence({
          confidence: "confirmed",
          match: "application/ld+json",
          meaning: "Structured metadata can expose organization names, social profiles, product types, and contact points.",
          query: `GET https://${domain}/`,
          recordType: "HTML",
          signal: "json-ld",
          value: `blocks: ${jsonLd.length}`,
        }),
      ),
    );
  }
  return technologies;
}

function analyzeJsBody(
  scriptUrl: string,
  body: string,
): DetectedTechnology[] {
  const technologies: DetectedTechnology[] = detectProviderTechnologies([
    {
      query: `GET ${scriptUrl}`,
      recordType: "FILE",
      signal: "js-bundle",
      value: body,
    },
  ]);
  const patterns = [
    { id: "next-js-bundle", name: "Next.js bundle", category: "Web framework" as const, pattern: /__NEXT_DATA__|_next\/static/i },
    { id: "nuxt-js-bundle", name: "Nuxt bundle", category: "Web framework" as const, pattern: /__NUXT__|_nuxt\//i },
    { id: "apollo-client", name: "Apollo Client", category: "Web framework" as const, pattern: /__APOLLO_STATE__|ApolloClient/i },
    { id: "webpack-bundle", name: "Webpack bundle", category: "Web framework" as const, pattern: /webpackChunk|__webpack_require__/i },
    { id: "vite-bundle", name: "Vite bundle", category: "Web framework" as const, pattern: /__vite__|vite\/preload-helper/i },
  ];
  for (const rule of patterns) {
    const match = body.match(rule.pattern)?.[0];
    if (!match) continue;
    technologies.push(
      technologyFromEvidence(
        {
          category: rule.category,
          description: `${rule.name} was identified inside a fetched public JavaScript bundle.`,
          hasLogin: null,
          homepage: null,
          id: rule.id,
          name: rule.name,
        },
        evidence({
          confidence: "strong",
          match,
          meaning: "The signature appears in a public JavaScript asset loaded by the site.",
          query: `GET ${scriptUrl}`,
          recordType: "FILE",
          signal: "js-bundle",
          value: match,
        }),
      ),
    );
  }
  const secretPatterns = [
    { label: "AWS access-key-shaped identifier", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
    { label: "Google API-key-shaped identifier", pattern: /\bAIza[0-9A-Za-z_-]{30,45}\b/g },
    { label: "Stripe publishable-key-shaped identifier", pattern: /\bpk_(?:live|test)_[0-9A-Za-z]{12,}\b/g },
    { label: "Sentry DSN", pattern: /https:\/\/[0-9a-f]{16,64}@[^"'\s]+\/\d+/gi },
  ];
  for (const item of secretPatterns) {
    const value = body.match(item.pattern)?.[0];
    if (!value) continue;
    technologies.push(
      securityFinding(
        `client-key-${slug(item.label)}`,
        item.label,
        "A public JavaScript bundle contains a vendor credential-shaped identifier. SenderStack stores only a redacted fingerprint.",
        item.label.includes("publishable") ? "informational" : "medium",
        evidence({
          confidence: "strong",
          match: item.label,
          meaning: "Client-side keys may be intentionally public, but they reveal vendor usage and should have appropriate restrictions.",
          query: `GET ${scriptUrl}`,
          recordType: "FILE",
          signal: "js-bundle",
          value: redactSecret(value),
        }),
      ),
    );
  }
  return technologies;
}

function recordIsCatalogued(
  type: DnsQueryResult["type"],
  query: string,
  rawValue: string,
): boolean {
  const normalized =
    type === "MX"
      ? rawValue.trim().split(/\s+/).at(-1) ?? rawValue
      : rawValue;
  const configuration =
    type === "CNAME"
      ? {
          recordType: "CNAME" as const,
          rules: CNAME_RULES,
          signal: "cname" as const,
          valueKind: "hostname" as const,
        }
      : type === "MX"
        ? {
            recordType: "MX" as const,
            rules: MX_RULES,
            signal: "mx" as const,
            valueKind: "hostname" as const,
          }
        : type === "NS"
          ? {
              recordType: "NS" as const,
              rules: NS_RULES,
              signal: "ns" as const,
              valueKind: "hostname" as const,
            }
          : type === "TXT"
            ? {
                recordType: "TXT" as const,
                rules: TXT_RULES,
                signal: "txt" as const,
                valueKind: "prefix" as const,
              }
            : null;
  if (!configuration) return false;
  return (
    detectionsFromRules(
      [{ query, value: normalized }],
      configuration.rules,
      {
        confidence: "strong",
        meaning: "Catalog reconciliation check.",
        recordType: configuration.recordType,
        signal: configuration.signal,
        valueKind: configuration.valueKind,
      },
    ).length > 0
  );
}

function pathFinding(domain: string, record: PathProbeRecord): DetectedTechnology {
  const severity = pathSeverity(record.path);
  const signal =
    record.path.startsWith("/.well-known/")
      ? "well-known"
      : /^\/api|swagger|openapi|graphql/i.test(record.path)
        ? "api-discovery"
        : "path-probe";
  return securityFinding(
    `path-${slug(record.path)}`,
    `Public path · ${record.path}`,
    `The server returned HTTP ${record.statusCode} for a curated public-path probe.`,
    severity,
    evidence({
      confidence: record.statusCode === 200 ? "strong" : "indicative",
      match: record.path,
      meaning: "Existence is inferred from a distinct 200/401/403 HEAD response; no authentication or payload was attempted.",
      query: `HEAD https://${domain}${record.path}`,
      recordType: "HTTP",
      signal,
      value: `HTTP ${record.statusCode}${record.contentType ? ` · ${record.contentType}` : ""}`,
    }),
  );
}

function securityFinding(
  id: string,
  name: string,
  description: string,
  severity: Severity,
  findingEvidence: TechnologyEvidence,
): DetectedTechnology {
  return technologyFromEvidence(
    {
      category: "Security",
      description,
      hasLogin: null,
      homepage: null,
      id,
      name,
      severity,
    },
    findingEvidence,
  );
}

function evidence(
  item: TechnologyEvidence,
): TechnologyEvidence {
  return item;
}

function outcome(
  context: StageContext,
  intelligence: Partial<PublicIntelligence>,
  technologies: DetectedTechnology[],
): IntelligenceStageOutcome {
  return {
    dnsObservations: context.client.observations,
    intelligence,
    lookupCount: context.client.lookupCount,
    technologies: mergeTechnologies(technologies),
    warnings: [...context.warnings, ...context.client.warnings],
  };
}

function emptyWebProfile(): PublicWebProfile {
  return {
    analyticsIds: [],
    apiEndpoints: [],
    apiSchemaAnalysis: null,
    apiSchemaUrls: [],
    apiSurface: [],
    cookieNames: [],
    faviconHash: null,
    headers: {},
    hreflangs: [],
    metadata: {},
    networkRequests: [],
    paths: [],
    robotsPaths: [],
    scannedPages: [],
    scriptSources: [],
    sitemapUrls: [],
    jsAnalysis: null,
    retrieval: null,
  };
}

export function combinedWeb(
  stageResults: Partial<Record<ReconStageId, ReconStageResult>>,
): PublicWebProfile {
  const profiles = Object.values(stageResults)
    .map((stage) => stage?.intelligence?.web)
    .filter((web): web is PublicWebProfile => Boolean(web));
  const merged = emptyWebProfile();
  for (const web of profiles) {
    merged.analyticsIds.push(...web.analyticsIds);
    merged.apiEndpoints.push(...web.apiEndpoints);
    merged.apiSchemaUrls?.push(...(web.apiSchemaUrls ?? []));
    merged.apiSurface = mergeApiSurface(
      merged.apiSurface ?? [],
      web.apiSurface ?? [],
    );
    merged.cookieNames.push(...web.cookieNames);
    merged.faviconHash ??= web.faviconHash;
    Object.assign(merged.headers, web.headers);
    merged.hreflangs.push(...web.hreflangs);
    Object.assign(merged.metadata, web.metadata);
    merged.networkRequests?.push(...(web.networkRequests ?? []));
    merged.paths.push(...web.paths);
    merged.robotsPaths.push(...web.robotsPaths);
    merged.scannedPages?.push(...(web.scannedPages ?? []));
    merged.scriptSources.push(...web.scriptSources);
    merged.sitemapUrls.push(...web.sitemapUrls);
    if (web.retrieval) merged.retrieval = web.retrieval;
    if (web.apiSchemaAnalysis) {
      merged.apiSchemaAnalysis = web.apiSchemaAnalysis;
    }
    if (web.jsAnalysis) merged.jsAnalysis = web.jsAnalysis;
  }
  merged.analyticsIds = unique(merged.analyticsIds);
  merged.apiEndpoints = unique([
    ...merged.apiEndpoints,
    ...apiEndpointUrls(merged.apiSurface ?? []),
  ]);
  merged.apiSchemaUrls = unique(merged.apiSchemaUrls ?? []);
  merged.apiSurface = mergeApiSurface(merged.apiSurface ?? []).slice(0, 250);
  merged.cookieNames = unique(merged.cookieNames);
  merged.hreflangs = unique(merged.hreflangs);
  merged.networkRequests = dedupeBy(
    merged.networkRequests ?? [],
    (item) => `${item.method}:${item.urlTemplate}`,
  ).slice(0, 500);
  merged.paths = dedupeBy(merged.paths, (item) => item.path);
  merged.robotsPaths = unique(merged.robotsPaths);
  merged.scannedPages = unique(merged.scannedPages ?? []);
  merged.scriptSources = unique(merged.scriptSources);
  merged.sitemapUrls = unique(merged.sitemapUrls);
  return merged;
}

function apiSurfaceFromNetwork(
  requests: WebNetworkRequestEvidence[],
  observedAt: string,
): ApiEndpointEvidence[] {
  return requests
    .filter(isApiLikeNetworkRequest)
    .map((request) => ({
      authHints: request.headerNames
        .filter((name) => /authorization|api[-_]?key|x-auth-token/i.test(name))
        .map((name) => `Request header: ${name}`),
      confidence: "confirmed" as const,
      firstParty: request.firstParty,
      firstSeenAt: request.firstSeenAt || observedAt,
      host: request.host,
      lastSeenAt: request.lastSeenAt || observedAt,
      method: request.method,
      protocol: /graphql/i.test(request.path)
        ? ("graphql" as const)
        : /^wss?:/i.test(request.urlTemplate)
          ? ("websocket" as const)
          : ("http" as const),
      request: {
        contentTypes: [],
        fields: request.requestBodyFields.map((name) => ({
          location: "body" as const,
          name,
          required: null,
          type: "unknown",
        })),
        headerNames: request.headerNames,
        queryParameters: request.queryParameters,
      },
      response: {
        contentTypes: request.contentType ? [request.contentType] : [],
        fields: [],
        statusCodes:
          request.statusCode === null ? [] : [String(request.statusCode)],
      },
      sensitiveValuesRedacted: true as const,
      sources: [
        {
          detail: "Observed in the rendered page's browser network activity",
          lineNumber: null,
          sourceType: "network" as const,
          sourceUrl: request.urlTemplate,
        },
      ],
      urlTemplate: request.urlTemplate,
    }));
}

function isApiLikeNetworkRequest(
  request: WebNetworkRequestEvidence,
): boolean {
  return Boolean(
    /xhr|fetch|websocket|eventsource/i.test(request.resourceType ?? "") ||
      /json|graphql|event-stream/i.test(request.contentType ?? "") ||
      /(?:^|\/)(?:api|graphql|collect|capture|events?|ingest|track)(?:\/|$)/i.test(
        request.path,
      ) ||
      !["GET", "HEAD", "OPTIONS"].includes(request.method),
  );
}

class DirectHomepageSupersededError extends Error {
  constructor() {
    super("Spider rendered evidence already recovered the homepage.");
    this.name = "DirectHomepageSupersededError";
  }
}

function uniqueFoundationIps(
  stages: Partial<Record<ReconStageId, ReconStageResult>>,
): string[] {
  return unique(
    (stages.foundation?.foundation ?? []).flatMap((query) =>
      query.records
        .filter((record) => record.type === "A" || record.type === "AAAA")
        .map((record) => record.data),
    ),
  );
}

function normalizeDiscoveredHostname(
  rawName: string,
  domain: string,
): string | null {
  const hostname = rawName
    .trim()
    .toLowerCase()
    .replace(/^\*\./, "")
    .replace(/\.$/, "");
  if (!/^[a-z0-9.-]+$/.test(hostname)) return null;
  if (hostname !== domain && !hostname.endsWith(`.${domain}`)) return null;
  return hostname;
}

function isSensitiveHostname(hostname: string): boolean {
  return hostname
    .split(".")
    .some((label) => SENSITIVE_LABELS.has(label) || /^(?:dev|test|stage|qa|uat)[-_]?\d*$/.test(label));
}

function isSensitivePath(path: string): boolean {
  return /(?:admin|backup|config|internal|private|secret|stage|test|dev|actuator|swagger|graphql|\.git|\.env|dump|db\.sql)/i.test(
    path,
  );
}

function isApiDocumentationPath(path: string): boolean {
  return /(?:openapi|swagger|api-docs|\/api\/docs)(?:[./-]|$)/i.test(path);
}

export function selectRepresentativePageUrls(
  candidates: string[],
  domain: string,
  homepageUrl: string,
  limit = MAX_REPRESENTATIVE_PAGES,
): string[] {
  const homepage = new URL(homepageUrl);
  const normalizedHomepage = normalizePageUrl(homepage);
  const ranked = new Map<
    string,
    { category: string; score: number; url: string }
  >();

  for (const value of candidates) {
    let url: URL;
    try {
      url = new URL(value, homepage);
    } catch {
      continue;
    }
    if (!isAllowedPageHost(url.toString(), domain, homepageUrl)) continue;
    if (
      url.protocol !== "https:" ||
      (url.port && url.port !== "443") ||
      url.username ||
      url.password
    ) {
      continue;
    }
    url.hash = "";
    url.search = "";
    const normalized = normalizePageUrl(url);
    if (
      normalized === normalizedHomepage ||
      url.pathname === "/" ||
      /(?:\.(?:avif|css|gif|ico|jpe?g|js|json|map|pdf|png|svg|webp|xml|zip)|\/(?:admin|cart|checkout|logout)(?:\/|$))/i.test(
        url.pathname,
      )
    ) {
      continue;
    }

    const classification = classifyRepresentativePath(url.pathname);
    const existing = ranked.get(normalized);
    if (!existing || classification.score > existing.score) {
      ranked.set(normalized, {
        ...classification,
        url: normalized,
      });
    }
  }

  const sorted = [...ranked.values()].sort(
    (left, right) =>
      right.score - left.score ||
      new URL(left.url).pathname.length -
        new URL(right.url).pathname.length ||
      left.url.localeCompare(right.url),
  );
  const selected: typeof sorted = [];
  const selectedCategories = new Set<string>();
  for (const candidate of sorted) {
    if (selectedCategories.has(candidate.category)) continue;
    selected.push(candidate);
    selectedCategories.add(candidate.category);
    if (selected.length >= limit) return selected.map((item) => item.url);
  }
  for (const candidate of sorted) {
    if (selected.some((item) => item.url === candidate.url)) continue;
    selected.push(candidate);
    if (selected.length >= limit) break;
  }
  return selected.map((item) => item.url);
}

function classifyRepresentativePath(pathname: string): {
  category: string;
  score: number;
} {
  const path = pathname.toLowerCase();
  const rules = [
    { category: "commercial", pattern: /\/(?:pricing|plans)(?:\/|$)/, score: 100 },
    { category: "auth", pattern: /\/(?:login|sign-in|signin)(?:\/|$)/, score: 96 },
    { category: "auth", pattern: /\/(?:signup|sign-up|register)(?:\/|$)/, score: 94 },
    { category: "product", pattern: /\/(?:product|platform|features?)(?:\/|$)/, score: 90 },
    { category: "solutions", pattern: /\/(?:solutions?|use-cases?)(?:\/|$)/, score: 86 },
    { category: "docs", pattern: /\/(?:docs?|developers?|api)(?:\/|$)/, score: 82 },
    { category: "content", pattern: /\/(?:blog|resources?|guides?)(?:\/|$)/, score: 70 },
    { category: "company", pattern: /\/(?:contact|about|company)(?:\/|$)/, score: 60 },
  ];
  return (
    rules.find((rule) => rule.pattern.test(path)) ?? {
      category: "other",
      score: 20,
    }
  );
}

function isAllowedPageHost(
  value: string,
  domain: string,
  homepageUrl: string,
): boolean {
  try {
    const hostname = new URL(value).hostname.toLowerCase();
    const homepageHostname = new URL(homepageUrl).hostname.toLowerCase();
    return hostname === domain || hostname === homepageHostname;
  } catch {
    return false;
  }
}

function normalizePageUrl(url: URL): string {
  const normalized = new URL(url);
  normalized.hash = "";
  normalized.search = "";
  if (normalized.pathname !== "/") {
    normalized.pathname = normalized.pathname.replace(/\/+$/, "");
  }
  return normalized.toString();
}

function looksLikeHtmlDocument(body: string, headers: Headers): boolean {
  const contentType = headers.get("content-type");
  return Boolean(
    contentType?.match(/text\/html|application\/xhtml\+xml/i) ||
      /<!doctype\s+html|<html\b|<head\b|<body\b/i.test(body.slice(0, 4_096)),
  );
}

function extractAttributeUrls(
  html: string,
  tag: string,
  attribute: string,
  baseUrl: string,
  limit: number,
): string[] {
  const pattern = new RegExp(`<${tag}\\b([^>]*)>`, "gi");
  const attributePattern = new RegExp(
    `\\b${attribute}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>]+))`,
    "i",
  );
  const urls: string[] = [];
  for (const match of html.matchAll(pattern)) {
    const raw = (match[1] ?? "").match(attributePattern);
    const value = raw?.[1] ?? raw?.[2] ?? raw?.[3];
    if (!value) continue;
    try {
      const resolved = new URL(value, baseUrl);
      if (resolved.protocol === "https:") urls.push(resolved.toString());
    } catch {
      continue;
    }
    if (urls.length >= limit) break;
  }
  return unique(urls);
}

function prioritizeScriptUrls(values: string[], domain: string): string[] {
  return unique(
    values.flatMap((value) => {
      const normalized = normalizeScriptUrl(value);
      return normalized ? [normalized] : [];
    }),
  ).sort(
    (left, right) =>
      scriptPriority(right, domain) - scriptPriority(left, domain) ||
      left.localeCompare(right),
  );
}

function scriptPriority(value: string, domain: string): number {
  try {
    const url = new URL(value);
    const firstParty =
      url.hostname === domain || url.hostname.endsWith(`.${domain}`);
    let score = firstParty ? 200 : 50;
    if (
      /(?:^|[-/_.])(?:entry|main|app|index|runtime|vendor|chunk|bundle)(?:[-/_.]|$)/i.test(
        url.pathname,
      )
    ) {
      score += 40;
    }
    if (
      /(?:analytics|consent|pixel|tag|tracking|telemetry|marketing|posthog)/i.test(
        url.pathname,
      )
    ) {
      score += 35;
    }
    if (/\.(?:m?js)(?:$|\?)/i.test(`${url.pathname}${url.search}`)) {
      score += 10;
    }
    return score;
  } catch {
    return 0;
  }
}

export function extractJavaScriptImports(
  body: string,
  baseUrl: string,
): string[] {
  const specifiers = new Set<string>();
  const patterns = [
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g,
    /\b(?:import|export)\s*(?!\()(?:[^;"']{0,500}?\bfrom\s*)?["']([^"']+)["']/g,
  ];
  for (const pattern of patterns) {
    for (const match of body.matchAll(pattern)) {
      const specifier = match[1]?.trim();
      if (
        !specifier ||
        !(
          specifier.startsWith(".") ||
          specifier.startsWith("/") ||
          specifier.startsWith("https://") ||
          specifier.startsWith("//")
        )
      ) {
        continue;
      }
      const normalized = normalizeScriptUrl(specifier, baseUrl);
      if (normalized) specifiers.add(normalized);
      if (specifiers.size >= 100) return [...specifiers].sort();
    }
  }
  return [...specifiers].sort();
}

function normalizeScriptUrl(value: string, baseUrl?: string): string | null {
  try {
    const url = baseUrl ? new URL(value, baseUrl) : new URL(value);
    if (
      url.protocol !== "https:" ||
      (url.port && url.port !== "443") ||
      url.username ||
      url.password
    ) {
      return null;
    }
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

function extractAnalyticsIds(value: string): string[] {
  return unique(
    [
      ...value.matchAll(/\b(?:GTM-[A-Z0-9]+|UA-\d+-\d+|G-[A-Z0-9]{5,}|AW-\d{5,})\b/gi),
    ].map((match) => match[0].toUpperCase()),
  ).slice(0, 100);
}

function extractHreflangs(html: string): string[] {
  return unique(
    [...html.matchAll(/\bhreflang\s*=\s*["']([^"']+)["']/gi)].map(
      (match) => match[1].toLowerCase(),
    ),
  ).slice(0, 100);
}

function extractMetadata(html: string): Record<string, string> {
  const metadata: Record<string, string> = {};
  for (const match of html.matchAll(/<meta\b([^>]*)>/gi)) {
    const attributes = match[1] ?? "";
    const key =
      attributes.match(/\b(?:name|property)\s*=\s*["']([^"']+)["']/i)?.[1];
    const content = attributes.match(/\bcontent\s*=\s*["']([^"']*)["']/i)?.[1];
    if (!key || !content || Object.keys(metadata).length >= 50) continue;
    metadata[key.toLowerCase()] = decodeXml(content).slice(0, 500);
  }
  return metadata;
}

function extractCookieNames(headers: Headers): string[] {
  const value = headers.get("set-cookie");
  if (!value) return [];
  return unique(
    splitSetCookie(value)
      .map((cookie) => cookie.split(";", 1)[0].split("=", 1)[0].trim())
      .filter(Boolean),
  );
}

function securityHeaders(headers: Headers): Record<string, string> {
  const names = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "server",
    "x-powered-by",
  ];
  return Object.fromEntries(
    names.flatMap((name) => {
      const value = headers.get(name);
      return value ? [[name, truncate(value, 2_000)]] : [];
    }),
  );
}

function shodanFaviconHash(bytes: Uint8Array): number {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 8_192) {
    binary += String.fromCharCode(...bytes.slice(index, index + 8_192));
  }
  const base64 = `${btoa(binary).match(/.{1,76}/g)?.join("\n") ?? ""}\n`;
  return murmurHash3(base64, 0);
}

function murmurHash3(value: string, seed: number): number {
  const remainder = value.length & 3;
  const bytes = value.length - remainder;
  let hash = seed;
  let index = 0;
  while (index < bytes) {
    let key =
      (value.charCodeAt(index) & 0xff) |
      ((value.charCodeAt(index + 1) & 0xff) << 8) |
      ((value.charCodeAt(index + 2) & 0xff) << 16) |
      ((value.charCodeAt(index + 3) & 0xff) << 24);
    index += 4;
    key = Math.imul(key, 0xcc9e2d51);
    key = (key << 15) | (key >>> 17);
    key = Math.imul(key, 0x1b873593);
    hash ^= key;
    hash = (hash << 13) | (hash >>> 19);
    hash = Math.imul(hash, 5) + 0xe6546b64;
  }
  let key = 0;
  if (remainder === 3) key ^= (value.charCodeAt(index + 2) & 0xff) << 16;
  if (remainder >= 2) key ^= (value.charCodeAt(index + 1) & 0xff) << 8;
  if (remainder >= 1) {
    key ^= value.charCodeAt(index) & 0xff;
    key = Math.imul(key, 0xcc9e2d51);
    key = (key << 15) | (key >>> 17);
    key = Math.imul(key, 0x1b873593);
    hash ^= key;
  }
  hash ^= value.length;
  hash ^= hash >>> 16;
  hash = Math.imul(hash, 0x85ebca6b);
  hash ^= hash >>> 13;
  hash = Math.imul(hash, 0xc2b2ae35);
  hash ^= hash >>> 16;
  return hash | 0;
}

function parseSslLabsCertificate(value: unknown): CertificateRecord | null {
  const root = objectValue(value);
  const endpoints = arrayValue(root?.endpoints).map(objectValue).filter(Boolean);
  const endpoint = endpoints[0];
  const details = objectValue(endpoint?.details);
  const cert = objectValue(details?.cert);
  if (!cert) return null;
  return {
    expiresAt: timestampToIso(cert.notAfter),
    grade: stringValue(endpoint?.grade),
    issuer: stringValue(cert.issuerSubject),
    sans: stringArray(cert.altNames).slice(0, 250),
    source: "ssllabs-cache",
    subject: stringValue(cert.subject),
  };
}

function versionedTechnologies(
  stages: Partial<Record<ReconStageId, ReconStageResult>>,
): Array<{ name: string; version: string }> {
  const found = new Map<string, { name: string; version: string }>();
  for (const technology of Object.values(stages).flatMap(
    (stage) => stage?.technologies ?? [],
  )) {
    for (const item of technology.evidence) {
      const version = item.value.match(/\b\d+\.\d+(?:\.\d+){0,2}\b/)?.[0];
      if (!version) continue;
      found.set(`${technology.id}:${version}`, { name: technology.name, version });
    }
  }
  return [...found.values()];
}

function severityFromCvss(score: number | null): Severity {
  if (score === null) return "informational";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function cveDescription(cve: Record<string, unknown> | null): string {
  const descriptions = arrayValue(cve?.descriptions).map(objectValue).filter(Boolean);
  return (
    descriptions.find((item) => stringValue(item?.lang) === "en")
      ? stringValue(descriptions.find((item) => stringValue(item?.lang) === "en")?.value)
      : stringValue(descriptions[0]?.value)
  ) ?? "";
}

function cveScore(cve: Record<string, unknown> | null): number | null {
  const metrics = objectValue(cve?.metrics);
  for (const key of ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const metric = objectValue(arrayValue(metrics?.[key])[0]);
    const data = objectValue(metric?.cvssData);
    const score = numberValue(data?.baseScore);
    if (score !== null) return score;
  }
  return null;
}

function rdapOrganization(payload: Record<string, unknown> | null): string | null {
  for (const entity of arrayValue(payload?.entities).map(objectValue).filter(Boolean)) {
    const vcard = arrayValue(entity?.vcardArray);
    const rows = Array.isArray(vcard[1]) ? vcard[1] : [];
    for (const row of rows) {
      if (!Array.isArray(row) || row[0] !== "org") continue;
      return stringValue(row[3]);
    }
  }
  return null;
}

function rdapRegistrar(payload: Record<string, unknown> | null): string | null {
  for (const entity of arrayValue(payload?.entities).map(objectValue).filter(Boolean)) {
    if (!stringArray(entity?.roles).includes("registrar")) continue;
    const vcard = arrayValue(entity?.vcardArray);
    const rows = Array.isArray(vcard[1]) ? vcard[1] : [];
    for (const row of rows) {
      if (!Array.isArray(row) || row[0] !== "fn") continue;
      return stringValue(row[3]);
    }
    return stringValue(entity?.handle);
  }
  return null;
}

function eventDate(
  events: Array<Record<string, unknown> | null>,
  action: string,
): string | null {
  const event = events.find(
    (item) => stringValue(item?.eventAction)?.toLowerCase() === action,
  );
  return stringValue(event?.eventDate);
}

function classifyNetwork(
  organization: string,
): AsnRecord["classification"] {
  if (/amazon|google|microsoft|cloudflare|akamai|fastly|digitalocean|hetzner|oracle cloud/i.test(organization)) {
    return "cloud";
  }
  if (/hosting|network|telecom|communications|internet|data center|datacenter/i.test(organization)) {
    return "shared";
  }
  return organization === "Unknown network" ? "unknown" : "company";
}

function dedupeAsns(records: AsnRecord[]): AsnRecord[] {
  return dedupeBy(records, (item) => `${item.asn}:${item.prefix}`);
}

function pathSeverity(path: string): Severity {
  if (/\.git|\.env$|dump\.sql|db\.sql|actuator\/(?:env|mappings)/i.test(path)) {
    return "critical";
  }
  if (/server-status|server-info|phpinfo|config\.|swagger|openapi/i.test(path)) {
    return "high";
  }
  if (/admin|manage|console|graphql|package\.json|composer|Gemfile/i.test(path)) {
    return "medium";
  }
  if (path.startsWith("/.well-known/")) return "informational";
  return "low";
}

function sameHeadSignature(
  candidate: PublicFetchResult,
  baseline: PublicFetchResult | null,
): boolean {
  if (!baseline || candidate.statusCode !== baseline.statusCode) return false;
  const candidateType = candidate.headers.get("content-type");
  const baselineType = baseline.headers.get("content-type");
  if (
    (candidate.statusCode === 401 || candidate.statusCode === 403) &&
    candidateType === baselineType
  ) {
    // A site-wide authentication or access-control response is not evidence
    // that the probed path exists. Only a response distinct from the random
    // baseline can support a path finding.
    return true;
  }
  const candidateLength = candidate.headers.get("content-length");
  const baselineLength = baseline.headers.get("content-length");
  const candidateEtag = candidate.headers.get("etag");
  const baselineEtag = baseline.headers.get("etag");
  return Boolean(
    (candidateEtag && baselineEtag && candidateEtag === baselineEtag) ||
      (candidateLength &&
        baselineLength &&
        candidateLength === baselineLength &&
        candidateType === baselineType),
  );
}

function packageNamesLinkedToDomain(
  ecosystem: "docker" | "maven" | "npm" | "pypi" | "rubygems",
  body: string,
  domain: string,
  fallbackName: string,
): string[] {
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    return [];
  }
  const root = objectValue(payload);
  if (!root) return [];

  if (ecosystem === "maven") {
    return unique(
      arrayValue(objectValue(root.response)?.docs)
        .map(objectValue)
        .filter((doc) => stringValue(doc?.g)?.toLowerCase() === domain.toLowerCase())
        .map((doc) => {
          const group = stringValue(doc?.g);
          const artifact = stringValue(doc?.a);
          return group && artifact ? `${group}:${artifact}` : null;
        })
        .filter((name): name is string => Boolean(name)),
    );
  }

  if (ecosystem === "npm") {
    const references = [
      stringValue(root.homepage),
      stringValue(root.repository),
      stringValue(objectValue(root.repository)?.url),
      stringValue(objectValue(root.bugs)?.url),
    ];
    return references.some((value) => referencesDomain(value, domain))
      ? [stringValue(root.name) ?? fallbackName]
      : [];
  }

  if (ecosystem === "pypi") {
    const info = objectValue(root.info);
    const references = [
      stringValue(info?.home_page),
      stringValue(info?.project_url),
      ...Object.values(objectValue(info?.project_urls) ?? {}).map(stringValue),
      stringValue(info?.author_email),
      stringValue(info?.maintainer_email),
    ];
    return references.some((value) => referencesDomain(value, domain))
      ? [stringValue(info?.name) ?? fallbackName]
      : [];
  }

  if (ecosystem === "rubygems") {
    const references = [
      stringValue(root.homepage_uri),
      stringValue(root.source_code_uri),
      stringValue(root.documentation_uri),
      stringValue(root.bug_tracker_uri),
      stringValue(root.mailing_list_uri),
    ];
    return references.some((value) => referencesDomain(value, domain))
      ? [stringValue(root.name) ?? fallbackName]
      : [];
  }

  return unique(
    arrayValue(root.results)
      .map(objectValue)
      .filter((result) =>
        [
          stringValue(result?.description),
          stringValue(result?.full_description),
        ].some((value) => referencesDomain(value, domain)),
      )
      .map((result) => stringValue(result?.repo_name) ?? stringValue(result?.name))
      .filter((name): name is string => Boolean(name)),
  );
}

function referencesDomain(
  value: string | null,
  domain: string,
): boolean {
  if (!value) return false;
  const normalized = value.trim().toLowerCase();
  const expected = domain.toLowerCase();
  if (normalized === expected || normalized.endsWith(`@${expected}`)) {
    return true;
  }
  try {
    const hostname = new URL(normalized).hostname.replace(/\.$/, "");
    return hostname === expected || hostname.endsWith(`.${expected}`);
  } catch {
    return false;
  }
}

function redactSecret(value: string): string {
  if (value.length <= 10) return "<redacted>";
  return `${value.slice(0, 5)}…${value.slice(-4)} (${value.length} chars)`;
}

function splitSetCookie(value: string): string[] {
  return value.split(/,(?=\s*[^;,=\s]+=[^;,]*)/g);
}

function hostnameSuffix(value: string): string {
  const hostname = value
    .replace(/^\d+\s+/, "")
    .replace(/\.$/, "")
    .toLowerCase();
  const labels = hostname.split(".").filter(Boolean);
  return labels.slice(-Math.min(3, labels.length)).join(".");
}

function addUnknown(
  target: Map<string, UnknownFingerprint>,
  observation: UnknownFingerprint,
): void {
  if (!observation.value || observation.value.length < 2) return;
  target.set(
    `${observation.fingerprintType}:${observation.value}`,
    observation,
  );
}

function stableToken(value: string): string {
  let hash = 2166136261;
  for (const character of value) {
    hash ^= character.charCodeAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(36);
}

function waybackTimestamp(value: string | null): string | null {
  if (!value || !/^\d{14}$/.test(value)) return null;
  return `${value.slice(0, 4)}-${value.slice(4, 6)}-${value.slice(6, 8)}T${value.slice(8, 10)}:${value.slice(10, 12)}:${value.slice(12, 14)}.000Z`;
}

function isUrlForDomain(value: string, domain: string): boolean {
  try {
    const hostname = new URL(value).hostname.toLowerCase();
    return hostname === domain || hostname.endsWith(`.${domain}`);
  } catch {
    return false;
  }
}

function timestampToIso(value: unknown): string | null {
  const timestamp = numberValue(value);
  return timestamp === null ? null : new Date(timestamp).toISOString();
}

function decodeXml(value: string): string {
  return value
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">");
}

function objectValue(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function arrayValue(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function stringArray(value: unknown): string[] {
  return arrayValue(value)
    .map(stringValue)
    .filter((item): item is string => Boolean(item));
}

function stringValue(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function numberValue(value: unknown): number | null {
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function unique<T>(values: T[]): T[] {
  return [...new Set(values)];
}

function dedupeBy<T>(values: T[], key: (value: T) => string): T[] {
  const seen = new Set<string>();
  return values.filter((value) => {
    const id = key(value);
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

function slug(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 100);
}

function truncate(value: string, length: number): string {
  return value.length <= length ? value : `${value.slice(0, length - 1)}…`;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Public source failed.";
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
