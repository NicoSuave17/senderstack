import type { DetectedProvider } from "@/lib/spf/catalog";
import { resolveSpf, type SpfResolution } from "@/lib/spf/resolver";
import {
  scanWebsite,
  type WebsiteScanOptions,
} from "@/lib/web/scanner";
import {
  runPublicIntelligenceStage,
} from "./intelligence";
import {
  CAA_RULES,
  CNAME_RULES,
  DKIM_SELECTOR_PROVIDERS,
  IP_RULES,
  MX_RULES,
  NS_RULES,
  TXT_RULES,
  detectionsFromRules,
  mergeTechnologies,
  technologyFromEvidence,
} from "./catalog";
import { DnsClient, mapWithConcurrency, type DnsClientOptions } from "./dns";
import {
  caaIssuer,
  deriveSpfPosture,
  parseDkimFinding,
  parseDmarc,
  parseMxHost,
  parseSrv,
} from "./parsers";
import {
  RECON_STAGE_IDS,
  type DetectedTechnology,
  type DkimFinding,
  type DnsQueryResult,
  type DnsRecord,
  type DnsRecordType,
  type MailSecurityReport,
  type PublicIntelligence,
  type ReconResult,
  type ReconStageId,
  type ReconStageResult,
  type TechnologyCategory,
} from "./types";
import { DNS_BRUTE_LABELS } from "./wordlist";
import { synthesizePublicIntelligence } from "./synthesis";

const FOUNDATION_TYPES: DnsRecordType[] = [
  "A",
  "AAAA",
  "MX",
  "TXT",
  "NS",
  "SOA",
  "CAA",
  "DNSKEY",
  "DS",
  "HTTPS",
  "SVCB",
  "NAPTR",
  "CNAME",
];

export const DKIM_SELECTORS = [
  "selector1",
  "selector2",
  "selector3",
  "google",
  "k1",
  "k2",
  "smtpapi",
  "mailgun",
  "mandrill",
  "klaviyo",
  "default",
  "dkim",
  "s1",
  "s2",
  "amazonses",
  "postmark",
  "brevo",
  "sendinblue",
  "zoho",
  "protonmail",
  "protonmail2",
  "protonmail3",
  "csmail",
  "mailchimp",
  "elasticemail",
  "sendgrid",
  "mailjet",
  "zcsend",
  "ses",
  "azurecommunicationsservice",
] as const;

const MAIL_QUERIES: Array<{ name: string; type: DnsRecordType }> = [
  { name: "_dmarc", type: "TXT" },
  { name: "_mta-sts", type: "TXT" },
  { name: "_smtp._tls", type: "TXT" },
  { name: "default._bimi", type: "TXT" },
  { name: "_25._tcp", type: "TLSA" },
  { name: "_443._tcp", type: "TLSA" },
  { name: "_autodiscover._tcp", type: "SRV" },
  { name: "_sip._tls", type: "SRV" },
  { name: "_sipfederationtls._tcp", type: "SRV" },
  { name: "_xmpp-client._tcp", type: "SRV" },
  { name: "_xmpp-server._tcp", type: "SRV" },
  { name: "_imaps._tcp", type: "SRV" },
  { name: "_submission._tcp", type: "SRV" },
  { name: "_caldavs._tcp", type: "SRV" },
  { name: "_carddavs._tcp", type: "SRV" },
  { name: "_ldap._tcp", type: "SRV" },
];

export const CNAME_SUBDOMAINS = [
  "shop",
  "store",
  "checkout",
  "order",
  "buy",
  "cart",
  "boutique",
  "outlet",
  "retail",
  "help",
  "support",
  "helpdesk",
  "tickets",
  "service",
  "contact",
  "crm",
  "go",
  "email",
  "marketing",
  "campaigns",
  "nurture",
  "status",
  "uptime",
  "health",
  "incidents",
  "docs",
  "wiki",
  "knowledge",
  "learn",
  "handbook",
  "guide",
  "manual",
  "help-docs",
  "community",
  "forum",
  "discuss",
  "talk",
  "chat",
  "groups",
  "app",
  "portal",
  "auth",
  "login",
  "sso",
  "account",
  "signin",
  "dashboard",
  "console",
  "panel",
  "admin",
  "mail",
  "webmail",
  "autodiscover",
  "autoconfig",
  "mta-sts",
  "imap",
  "pop",
  "smtp",
  "analytics",
  "track",
  "metrics",
  "stats",
  "jobs",
  "careers",
  "hiring",
  "talent",
  "blog",
  "news",
  "press",
  "media",
  "blog2",
  "podcast",
  "podcasting",
  "rss",
  "feed",
  "api",
  "dev",
  "staging",
  "test",
  "qa",
  "sandbox",
  "preview",
  "beta",
  "git",
  "code",
  "ci",
  "build",
  "cdn",
  "assets",
  "static",
  "images",
  "img",
  "downloads",
  "download",
  "files",
  "m",
  "mobile",
  "vpn",
  "remote",
  "proxy",
  "old",
  "legacy",
  "new",
  "v2",
  "search",
] as const;

const SERVICE_STAGE_SIZE = Math.ceil(CNAME_SUBDOMAINS.length / 4);

export type RunStageOptions = DnsClientOptions & {
  historyLoader?: (
    domain: string,
    stages: ReconStageResult[],
  ) => Promise<
    Pick<
      PublicIntelligence,
      | "changeHistory"
      | "passiveDns"
      | "relatedDomains"
      | "subdomainHistory"
      | "technologyHistory"
    >
  >;
  initialDnsResults?: DnsQueryResult[];
  priorStageResults?: Partial<Record<ReconStageId, ReconStageResult>>;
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
  websiteOptions?: Omit<WebsiteScanOptions, "initialDnsResults">;
};

export async function runReconStage(
  domain: string,
  stage: ReconStageId,
  options: RunStageOptions = {},
): Promise<ReconStageResult> {
  if (stage === "spf") return runSpfStage(domain, options);
  if (stage === "passive-dns") {
    const priorStages = Object.values(options.priorStageResults ?? {}).filter(
      (result): result is ReconStageResult => Boolean(result),
    );
    const loader =
      options.historyLoader ??
      (async (targetDomain: string, stages: ReconStageResult[]) => {
        const { historySnapshot } = await import("@/lib/history");
        return historySnapshot(targetDomain, stages);
      });
    const intelligence = await loader(domain, priorStages);
    return {
      dkim: [],
      dnsObservations: [],
      domain,
      foundation: [],
      intelligence,
      lookupCount: 0,
      mailRecords: [],
      serviceRecords: [],
      spf: null,
      stage,
      technologies: [],
      warnings: [],
      website: null,
    };
  }
  if (stage === "website") {
    const outcome = await scanWebsite(domain, {
      ...options.websiteOptions,
      initialDnsResults: options.initialDnsResults,
    });
    return {
      dnsObservations: outcome.dnsObservations,
      dkim: [],
      domain,
      foundation: [],
      lookupCount: outcome.lookupCount,
      mailRecords: [],
      serviceRecords: [],
      spf: null,
      stage,
      technologies: outcome.technologies,
      warnings: outcome.warnings,
      website: outcome.report,
    };
  }

  if (
    ![
      "foundation",
      "mail",
      "services-1",
      "services-2",
      "services-3",
      "services-4",
    ].includes(stage)
  ) {
    const outcome = await runPublicIntelligenceStage(domain, stage, {
      ...options,
      priorStageResults: options.priorStageResults ?? {},
    });
    return {
      dnsObservations: outcome.dnsObservations,
      dkim: [],
      domain,
      foundation: [],
      intelligence: outcome.intelligence,
      lookupCount: outcome.lookupCount,
      mailRecords: [],
      serviceRecords: [],
      spf: null,
      stage,
      technologies: outcome.technologies,
      warnings: outcome.warnings,
      website: outcome.website ?? null,
    };
  }

  const client = new DnsClient(options);
  if (stage === "foundation") {
    const foundation = await mapWithConcurrency(
      FOUNDATION_TYPES,
      6,
      (type) => client.queryOptional(domain, type),
    );
    const wildcardName = `senderstack-${stableToken(domain)}.${domain}`;
    const wildcardRecords = await mapWithConcurrency(
      ["A", "AAAA"] as DnsRecordType[],
      2,
      (type) => client.queryOptional(wildcardName, type),
    );
    return {
      dnsObservations: client.observations,
      dkim: [],
      domain,
      foundation,
      lookupCount: client.lookupCount,
      mailRecords: [],
      serviceRecords: wildcardRecords,
      spf: null,
      stage,
      technologies: mergeTechnologies(
        detectFoundationTechnologies(domain, foundation),
        detectWildcardDns(wildcardName, wildcardRecords),
        detectNsecPosture(wildcardName, wildcardRecords),
      ),
      warnings: [...client.warnings],
      website: null,
    };
  }

  if (stage === "mail") {
    const regularQueries = MAIL_QUERIES.map((query) => ({
      name: `${query.name}.${domain}`,
      type: query.type,
    }));
    const dkimQueries = DKIM_SELECTORS.map((selector) => ({
      name: `${selector}._domainkey.${domain}`,
      selector,
      type: "TXT" as const,
    }));
    const allRecords = await mapWithConcurrency(
      [...regularQueries, ...dkimQueries],
      6,
      (query) => client.queryOptional(query.name, query.type),
    );
    const mailRecords = allRecords.slice(0, regularQueries.length);
    const dkimRecords = allRecords.slice(regularQueries.length);
    const dkim = dkimQueries.flatMap((query, index) => {
      const values = dkimRecords[index].records.map((record) => record.data);
      const finding = parseDkimFinding(
        query.selector,
        query.name,
        values,
      );
      return finding ? [finding] : [];
    });

    return {
      dnsObservations: client.observations,
      dkim,
      domain,
      foundation: [],
      lookupCount: client.lookupCount,
      mailRecords,
      serviceRecords: [],
      spf: null,
      stage,
      technologies: detectMailTechnologies(mailRecords, dkim),
      warnings: [...client.warnings],
      website: null,
    };
  }

  const serviceStageIndex = Number(stage.slice(-1)) - 1;
  const subdomains = CNAME_SUBDOMAINS.slice(
    serviceStageIndex * SERVICE_STAGE_SIZE,
    (serviceStageIndex + 1) * SERVICE_STAGE_SIZE,
  );
  const serviceRecords = await mapWithConcurrency(
    [...subdomains],
    6,
    (subdomain) => client.queryOptional(`${subdomain}.${domain}`, "CNAME"),
  );
  const filteredServiceRecords = suppressWildcardAnswers(
    serviceRecords,
    options.priorStageResults?.foundation?.serviceRecords ?? [],
  );
  return {
    dnsObservations: client.observations,
    dkim: [],
    domain,
    foundation: [],
    lookupCount: client.lookupCount,
    mailRecords: [],
    serviceRecords: filteredServiceRecords,
    spf: null,
    stage,
    technologies: detectCnameTechnologies(filteredServiceRecords),
    warnings: [...client.warnings],
    website: null,
  };
}

function suppressWildcardAnswers(
  queries: DnsQueryResult[],
  wildcardQueries: DnsQueryResult[],
): DnsQueryResult[] {
  const wildcardAnswers = new Set(
    wildcardQueries.flatMap((query) =>
      query.records
        .filter((record) =>
          record.type === "A" ||
          record.type === "AAAA" ||
          record.type === "CNAME",
        )
        .map((record) => `${record.type}:${record.data.toLowerCase()}`),
    ),
  );
  if (wildcardAnswers.size === 0) return queries;

  return queries.map((query) => ({
    ...query,
    records: query.records.filter(
      (record) =>
        !wildcardAnswers.has(`${record.type}:${record.data.toLowerCase()}`),
    ),
  }));
}

export function assembleReconResult(
  domain: string,
  stageResults: Partial<Record<ReconStageId, ReconStageResult>>,
): ReconResult {
  const missing = RECON_STAGE_IDS.filter((stage) => !stageResults[stage]);
  if (missing.length > 0) {
    throw new Error(`The scan is incomplete. Missing stages: ${missing.join(", ")}.`);
  }

  const stages = RECON_STAGE_IDS.map(
    (stage) => stageResults[stage] as ReconStageResult,
  );
  const foundation = stageResults.foundation?.foundation ?? [];
  const mailRecords = stageResults.mail?.mailRecords ?? [];
  const serviceRecords = stages.flatMap((stage) => stage.serviceRecords);
  const spf = stageResults.spf?.spf as SpfResolution;
  const dkim = stageResults.mail?.dkim ?? [];
  const website =
    stageResults["spider-render"]?.website ??
    stageResults.website?.website ??
    undefined;
  const warnings = new Set(stages.flatMap((stage) => stage.warnings));
  for (const warning of spf.warnings) warnings.add(warning);
  if (spf.error) warnings.add(spf.error);

  const dmarc = parseDmarc(
    recordsFor(mailRecords, "_dmarc", "TXT").map((record) => record.data),
  );
  const rootTerms = spf.records.find((record) => record.via === "root")?.terms;
  const spfPosture = deriveSpfPosture(rootTerms);
  let hasPostureWarnings = spf.warnings.length > 0 || spf.status === "error";

  if (!spf.rootRecord) {
    warnings.add("No SPF record is published.");
    hasPostureWarnings = true;
  }
  if (!dmarc.enabled) {
    warnings.add("No DMARC policy is published.");
    hasPostureWarnings = true;
  }
  if (spfPosture.allPolicy === "allow_all") {
    warnings.add("The SPF policy uses +all, which authorizes every sender.");
    hasPostureWarnings = true;
  } else if (spfPosture.allPolicy === "missing" && spf.rootRecord) {
    warnings.add("The SPF record has no all policy.");
    hasPostureWarnings = true;
  }

  const dnskeyRecords = queryByType(foundation, "DNSKEY").flatMap(
    (query) => query.records,
  );
  const dsRecords = queryByType(foundation, "DS").flatMap(
    (query) => query.records,
  );
  const authenticatedData = foundation.some(
    (query) => query.authenticatedData && query.responseCode === 0,
  );
  const dnssecStatus =
    authenticatedData && dnskeyRecords.length > 0
      ? "validated"
      : dnskeyRecords.length > 0 || dsRecords.length > 0
        ? "signed"
        : "insecure";

  const mailSecurity: MailSecurityReport = {
    bimi:
      firstVersionedRecord(mailRecords, "default._bimi", /^v=BIMI1/i) ?? null,
    dkim,
    dmarc,
    mtaSts:
      firstVersionedRecord(mailRecords, "_mta-sts", /^v=STSv1/i) ?? null,
    openPgpKey: {
      status: "requires_mailbox",
      explanation:
        "OPENPGPKEY owner names are hashes of individual email addresses, so a domain-only scan cannot enumerate them.",
    },
    tlsRpt:
      firstVersionedRecord(mailRecords, "_smtp._tls", /^v=TLSRPTv1/i) ??
      null,
    tlsa: mailRecords.flatMap((query) =>
      query.records.filter((record) => record.type === "TLSA"),
    ),
  };

  const technologies = mergeTechnologies(
    ...stages.map((stage) => stage.technologies),
  );
  const synthesized = synthesizePublicIntelligence({
    dnssec: {
      authenticatedData,
      dnskeyRecords,
      dsRecords,
      status: dnssecStatus,
    },
    domain,
    foundation,
    mailSecurity,
    spf,
    spfPosture,
    stageResults,
    technologies,
  });
  const webCoverage = synthesized.publicIntelligence.web.retrieval?.coverage;
  if (
    webCoverage === "blocked" ||
    webCoverage === "unavailable" ||
    (!webCoverage && website?.status === "blocked")
  ) {
    hasPostureWarnings = true;
  }
  const domainHasAnyAnswer = foundation.some(
    (query) => query.records.length > 0,
  );
  const criticalFailure = !domainHasAnyAnswer && spf.status === "error";

  return {
    checkedDomain: domain,
    checkedAt: new Date().toISOString(),
    businessProfile: synthesized.businessProfile,
    changes: [],
    coverage: {
      completedStages: [...RECON_STAGE_IDS],
      ctSubdomainsDiscovered: synthesized.publicIntelligence.subdomains.filter(
        (host) => host.source === "ct",
      ).length,
      dkimSelectorsProbed: DKIM_SELECTORS.length,
      dnsBruteLabelsAttempted: DNS_BRUTE_LABELS.length,
      pathsProbed: synthesized.publicIntelligence.web.paths.length,
      publicSourcesQueried: 9,
      requestedStages: RECON_STAGE_IDS.length,
      subdomainsProbed: CNAME_SUBDOMAINS.length,
      unknownFingerprintsCaptured:
        synthesized.publicIntelligence.unknownFingerprints.length,
    },
    dnssec: {
      authenticatedData,
      dnskeyRecords,
      dsRecords,
      status: dnssecStatus,
    },
    error: criticalFailure
      ? "Core DNS records could not be resolved."
      : null,
    lookupCount: stages.reduce((sum, stage) => sum + stage.lookupCount, 0),
    mailSecurity,
    maturityAssessment: synthesized.maturityAssessment,
    publicIntelligence: synthesized.publicIntelligence,
    records: {
      foundation,
      probedCnames: serviceRecords,
      srv: mailRecords.filter((query) => query.type === "SRV"),
    },
    schemaVersion: 7,
    securityPosture: synthesized.securityPosture,
    spf,
    spfPosture,
    status: criticalFailure
      ? "error"
      : hasPostureWarnings
        ? "warning"
        : "healthy",
    technologies: synthesized.technologies,
    warnings: [...warnings],
    website,
  };
}

function detectFoundationTechnologies(
  domain: string,
  records: DnsQueryResult[],
): DetectedTechnology[] {
  const mx = queryByType(records, "MX").flatMap((query) =>
    query.records
      .filter((record) => record.type === "MX")
      .map((record) => ({
        query: query.name,
        value: parseMxHost(record.data).host,
      })),
  );
  const ns = queryByType(records, "NS").flatMap((query) =>
    query.records
      .filter((record) => record.type === "NS")
      .map((record) => ({ query: query.name, value: record.data })),
  );
  const txt = queryByType(records, "TXT").flatMap((query) =>
    query.records
      .filter(
        (record) =>
          record.type === "TXT" && !/^v=(?:spf1|DMARC1)/i.test(record.data),
      )
      .map((record) => ({ query: query.name, value: record.data })),
  );
  const caa = queryByType(records, "CAA").flatMap((query) =>
    query.records
      .filter((record) => record.type === "CAA")
      .map((record) => ({ query: query.name, value: caaIssuer(record.data) })),
  );
  const ips = queryByType(records, "A").flatMap((query) =>
    query.records
      .filter((record) => record.type === "A")
      .map((record) => ({ query: query.name, value: record.data })),
  );
  const ipv6 = queryByType(records, "AAAA").flatMap((query) =>
    query.records
      .filter((record) => record.type === "AAAA")
      .map((record) => ({ query: query.name, value: record.data })),
  );
  const cnames = records.flatMap((query) =>
    query.records
      .filter((record) => record.type === "CNAME")
      .map((record) => ({ query: query.name, value: record.data })),
  );
  const selfHostedMx = mx.some(
    (item) => item.value === domain || item.value.endsWith(`.${domain}`),
  )
    ? [
        technologyFromEvidence(
          {
            category: "Email hosting",
            description:
              "The domain's MX exchange is hosted beneath the domain itself.",
            hasLogin: null,
            homepage: null,
            id: "self-hosted-email",
            name: "Self-hosted email",
          },
          {
            confidence: "indicative",
            match: domain,
            meaning:
              "An MX hostname beneath the scanned domain suggests self-managed mail infrastructure.",
            query: domain,
            recordType: "MX",
            signal: "mx",
            value: mx.find(
              (item) =>
                item.value === domain || item.value.endsWith(`.${domain}`),
            )?.value as string,
          },
        ),
      ]
    : [];

  return mergeTechnologies(
    detectionsFromRules(mx, MX_RULES, {
      confidence: "confirmed",
      meaning: "The domain routes inbound mail through this provider.",
      recordType: "MX",
      signal: "mx",
      valueKind: "hostname",
    }),
    detectionsFromRules(ns, NS_RULES, {
      confidence: "confirmed",
      meaning: "The provider is authoritative for the domain's DNS zone.",
      recordType: "NS",
      signal: "ns",
      valueKind: "contains",
    }),
    detectionsFromRules(txt, TXT_RULES, {
      confidence: "strong",
      meaning:
        "A published verification token shows the domain was verified with this service; it does not prove current active use.",
      recordType: "TXT",
      signal: "txt",
      valueKind: "prefix",
    }),
    detectionsFromRules(caa, CAA_RULES, {
      confidence: "confirmed",
      meaning: "The domain authorizes this certificate authority to issue certificates.",
      recordType: "CAA",
      signal: "caa",
      valueKind: "hostname",
    }),
    detectionsFromRules(ips, IP_RULES, {
      confidence: "strong",
      meaning:
        "The domain resolves to an IP range published by this network provider.",
      recordType: "A",
      signal: "ip",
      valueKind: "cidr",
    }),
    detectionsFromRules(ipv6, IP_RULES, {
      confidence: "strong",
      meaning:
        "The domain resolves to an IPv6 range published by this network provider.",
      recordType: "AAAA",
      signal: "ip",
      valueKind: "cidr",
    }),
    detectionsFromRules(cnames, CNAME_RULES, {
      confidence: "confirmed",
      meaning: "The domain aliases a hostname to this provider.",
      recordType: "CNAME",
      signal: "cname",
      valueKind: "hostname",
    }),
    selfHostedMx,
  );
}

function detectMailTechnologies(
  records: DnsQueryResult[],
  dkim: DkimFinding[],
): DetectedTechnology[] {
  const cnameDetections = detectCnameTechnologies(records);
  const srvTargets = records.flatMap((query) =>
    query.records
      .filter((record) => record.type === "SRV")
      .map((record) => ({ query: query.name, value: parseSrv(record.data).target })),
  );
  const dkimDetections = dkim.flatMap((finding) => {
    if (finding.revoked) return [];
    const provider = DKIM_SELECTOR_PROVIDERS[finding.selector];
    if (!provider) return [];
    return [
      technologyFromEvidence(
        {
          category: dkimCategory(provider.id),
          description: `${provider.name} was identified from a valid DKIM selector published by the domain.`,
          hasLogin: null,
          homepage: null,
          id: provider.id,
          name: provider.name,
        },
        {
          confidence: "indicative",
          match: finding.selector,
          meaning:
            "A valid DKIM key is published under a selector commonly used by this provider; selector names are not exclusive.",
          query: finding.query,
          recordType: "TXT",
          signal: "dkim",
          value: finding.value,
        },
      ),
    ];
  });

  return mergeTechnologies(
    cnameDetections,
    detectionsFromRules(srvTargets, CNAME_RULES, {
      confidence: "strong",
      meaning: "An SRV service endpoint targets infrastructure at this provider.",
      recordType: "SRV",
      signal: "srv",
      valueKind: "hostname",
    }),
    dkimDetections,
  );
}

function detectCnameTechnologies(
  records: DnsQueryResult[],
): DetectedTechnology[] {
  const values = records.flatMap((query) =>
    query.records
      .filter((record) => record.type === "CNAME")
      .map((record) => ({ query: query.name, value: record.data })),
  );
  return detectionsFromRules(values, CNAME_RULES, {
    confidence: "confirmed",
    meaning: "A probed subdomain aliases directly to this provider.",
    recordType: "CNAME",
    signal: "cname",
    valueKind: "hostname",
  });
}

function runSpfStage(
  domain: string,
  options: RunStageOptions,
): Promise<ReconStageResult> {
  return resolveSpf(domain, {
    fetcher: options.fetcher,
    timeoutMs: options.timeoutMs,
  }).then((spf) => ({
    dnsObservations: spf.dnsQueries ?? [],
    dkim: [],
    domain,
    foundation: [],
    lookupCount: spf.lookupCount,
    mailRecords: [],
    serviceRecords: [],
    spf,
    stage: "spf",
    technologies: spf.providers.map(providerToTechnology),
    warnings: [],
    website: null,
  }));
}

function providerToTechnology(
  provider: DetectedProvider,
): DetectedTechnology {
  return {
    category: provider.category as TechnologyCategory,
    description: provider.description,
    evidence: provider.evidence.map((evidence) => ({
      confidence: "confirmed",
      match: evidence.targetDomain,
      meaning:
        evidence.mechanism === "record"
          ? "The domain itself matches this provider."
          : `The SPF policy authorizes this provider through ${evidence.mechanism}.`,
      query: evidence.sourceDomain,
      recordType: "TXT",
      signal: "spf",
      value: evidence.targetDomain,
    })),
    hasLogin: null,
    homepage: provider.homepage,
    id: provider.id,
    name: provider.name,
  };
}

function recordsFor(
  queries: DnsQueryResult[],
  namePrefix: string,
  type: DnsRecordType,
): DnsRecord[] {
  return queries
    .filter(
      (query) =>
        query.type === type &&
        (query.name === namePrefix ||
          query.name.startsWith(`${namePrefix}.`)),
    )
    .flatMap((query) =>
      query.records.filter((record) => record.type === type),
    );
}

function firstVersionedRecord(
  queries: DnsQueryResult[],
  namePrefix: string,
  pattern: RegExp,
): string | undefined {
  return recordsFor(queries, namePrefix, "TXT")
    .map((record) => record.data)
    .find((value) => pattern.test(value));
}

function queryByType(
  queries: DnsQueryResult[],
  type: DnsRecordType,
): DnsQueryResult[] {
  return queries.filter((query) => query.type === type);
}

function dkimCategory(providerId: string): TechnologyCategory {
  if (providerId === "microsoft-365" || providerId === "google-workspace") {
    return "Productivity suite";
  }
  if (providerId === "zoho-mail" || providerId === "proton-mail") {
    return "Email hosting";
  }
  return "Email delivery";
}

function detectWildcardDns(
  query: string,
  records: DnsQueryResult[],
): DetectedTechnology[] {
  const answers = records.flatMap((result) =>
    result.records.filter(
      (record) =>
        record.type === "A" ||
        record.type === "AAAA" ||
        record.type === "CNAME",
    ),
  );
  if (answers.length === 0) return [];
  return [
    technologyFromEvidence(
      {
        category: "Security",
        description:
          "A deterministic non-existent hostname resolved, indicating wildcard DNS.",
        hasLogin: null,
        homepage: null,
        id: "wildcard-dns",
        name: "Wildcard DNS",
        severity: "low",
      },
      {
        confidence: "confirmed",
        match: query,
        meaning:
          "Wildcard DNS can make brute-force discoveries ambiguous, so matching hostnames are retained with explicit evidence rather than assumed to exist.",
        query,
        recordType:
          answers[0].type === "AAAA"
            ? "AAAA"
            : answers[0].type === "CNAME"
              ? "CNAME"
              : "A",
        signal: "wildcard",
        value: answers.map((record) => record.data).join(", "),
      },
    ),
  ];
}

function detectNsecPosture(
  query: string,
  records: DnsQueryResult[],
): DetectedTechnology[] {
  const nsecRecords = records.flatMap((result) =>
    [...result.records, ...result.authorityRecords].filter(
      (record) => record.type === "NSEC" || record.type === "NSEC3",
    ),
  );
  return nsecRecords.slice(0, 5).map((record) =>
    technologyFromEvidence(
      {
        category: "Security",
        description:
          record.type === "NSEC"
            ? "A negative DNS response exposed an NSEC chain entry."
            : "The zone uses NSEC3 for authenticated denial of existence.",
        hasLogin: null,
        homepage: null,
        id: `dnssec-${record.type.toLowerCase()}`,
        name: record.type === "NSEC" ? "NSEC zone exposure" : "NSEC3 denial records",
        severity: record.type === "NSEC" ? "low" : "informational",
      },
      {
        confidence: "confirmed",
        match: record.type,
        meaning:
          record.type === "NSEC"
            ? "NSEC names may enable bounded public zone enumeration; SenderStack does not perform offline cracking."
            : "NSEC3 resists direct zone walking; offline hash cracking is outside this service.",
        query,
        recordType: record.type === "NSEC3" ? "NSEC3" : "NSEC",
        signal: "nsec",
        value: record.data,
      },
    ),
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
