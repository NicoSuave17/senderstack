import type {
  DomainInventoryItem,
  InventoryResponse,
} from "@/lib/inventory";
import type { ReconResult, TechnologyEvidence } from "@/lib/recon/types";
import type { SpfEvidence } from "@/lib/spf/catalog";
import { classifyWarning } from "@/lib/reporting";

const CSV_COLUMNS = [
  "domain",
  "section",
  "category",
  "name",
  "value",
  "status",
  "severity",
  "confidence",
  "source",
  "query",
  "meaning",
  "first_seen",
  "last_seen",
  "checked_at",
  "metadata",
] as const;

type CsvColumn = (typeof CSV_COLUMNS)[number];
type CsvRow = Record<CsvColumn, string>;

export function createDomainJsonExport(
  domain: DomainInventoryItem,
  exportedAt = new Date().toISOString(),
) {
  return {
    exportVersion: 1,
    exportedAt,
    record: domain,
    source: "SenderStack public domain intelligence",
  };
}

export function createInventoryJsonExport(
  inventory: InventoryResponse,
  exportedAt = new Date().toISOString(),
) {
  return {
    exportVersion: 1,
    exportedAt,
    inventory,
    source: "SenderStack public domain intelligence",
  };
}

export function domainToCsv(domain: DomainInventoryItem): string {
  const rows: CsvRow[] = [];
  const checkedAt = domain.lastCheckedAt ?? "";
  const add = (row: Partial<CsvRow>) => {
    rows.push({
      domain: domain.name,
      section: "",
      category: "",
      name: "",
      value: "",
      status: "",
      severity: "",
      confidence: "",
      source: "",
      query: "",
      meaning: "",
      first_seen: "",
      last_seen: "",
      checked_at: checkedAt,
      metadata: "",
      ...row,
    });
  };

  add({
    section: "domain",
    category: "summary",
    name: domain.name,
    status: domain.status,
    first_seen: domain.addedAt,
    last_seen: domain.lastCheckedAt ?? "",
    meaning: "Saved domain inventory record.",
    metadata: json({
      lastError: domain.lastError,
      lastSuccessAt: domain.lastSuccessAt,
      lookupCount: domain.lookupCount,
      toolCount: domain.toolCount,
      warningCount: domain.warningCount,
    }),
  });

  for (const tool of domain.tools) {
    if (tool.evidence.length === 0) {
      add({
        section: exportSectionForTool(tool.category),
        category: tool.category,
        name: tool.name,
        severity: tool.severity ?? "",
        first_seen: tool.firstSeenAt,
        last_seen: tool.lastSeenAt,
        meaning: tool.description,
        source: "catalog",
        metadata: json({
          hasLogin: tool.hasLogin,
          homepage: tool.homepage,
          id: tool.id,
        }),
      });
      continue;
    }
    for (const evidence of tool.evidence) {
      const normalized = normalizeEvidence(evidence);
      add({
        section: exportSectionForTool(tool.category),
        category: tool.category,
        name: tool.name,
        value: normalized.value,
        severity: tool.severity ?? "",
        confidence: normalized.confidence,
        source: normalized.source,
        query: normalized.query,
        meaning: normalized.meaning || tool.description,
        first_seen: tool.firstSeenAt,
        last_seen: tool.lastSeenAt,
        metadata: json({
          evidence,
          hasLogin: tool.hasLogin,
          homepage: tool.homepage,
          id: tool.id,
        }),
      });
    }
  }

  const recon = currentRecon(domain.latestResult);
  if (recon) addReconRows(recon, add);
  else if (domain.spfRecord) {
    add({
      section: "email_dns",
      category: "SPF",
      name: "Published SPF record",
      value: domain.spfRecord,
      source: "DNS TXT",
      meaning: "Lists the systems authorized to send email for this domain.",
    });
  }

  return [
    CSV_COLUMNS.map(csvCell).join(","),
    ...rows.map((row) => CSV_COLUMNS.map((column) => csvCell(row[column])).join(",")),
  ].join("\n");
}

function addReconRows(
  recon: ReconResult,
  add: (row: Partial<CsvRow>) => void,
) {
  for (const [sectionName, section] of Object.entries(recon.securityPosture)) {
    if (sectionName === "overall") {
      const overall = section as ReconResult["securityPosture"]["overall"];
      add({
        section: "security",
        category: "posture",
        name: "Overall security posture",
        value: `${overall.grade} · ${overall.score}`,
        status: overall.grade,
        meaning: "Composite score from the published email, DNS, TLS, web, and exposure signals.",
      });
      continue;
    }
    const posture = section as { findings: string[]; grade: string };
    add({
      section: "security",
      category: "posture",
      name: humanize(sectionName),
      value: posture.grade,
      status: posture.grade,
      meaning: posture.findings.join(" "),
      metadata: json(posture),
    });
  }

  const dnsGroups = [
    ...recon.records.foundation,
    ...recon.records.probedCnames,
    ...recon.records.srv,
  ];
  for (const query of dnsGroups) {
    for (const record of query.records) {
      add({
        section: "email_dns",
        category: record.type,
        name: record.name,
        value: record.data,
        status: String(query.responseCode),
        source: "public DNS answer",
        query: `${query.type} ${query.name}`,
        meaning: `${record.type} record published by the queried DNS name.`,
        metadata: json({
          authenticatedData: query.authenticatedData,
          ttlSeconds: record.ttl,
        }),
      });
    }
    for (const record of query.authorityRecords ?? []) {
      add({
        section: "email_dns",
        category: record.type,
        name: record.name,
        value: record.data,
        status: String(query.responseCode),
        source: "public DNS authority",
        query: `${query.type} ${query.name}`,
        meaning: "Authority-section data returned with the DNS response.",
        metadata: json({
          authenticatedData: query.authenticatedData,
          ttlSeconds: record.ttl,
        }),
      });
    }
  }

  add({
    section: "email_dns",
    category: "SPF",
    name: "Published SPF record",
    value: recon.spf.rootRecord ?? "",
    status: recon.spf.status,
    source: "DNS TXT",
    meaning: "Lists the systems authorized to send email for this domain.",
    metadata: json(recon.spfPosture),
  });
  add({
    section: "email_dns",
    category: "DMARC",
    name: "DMARC policy",
    value: recon.mailSecurity.dmarc.record ?? "",
    status: recon.mailSecurity.dmarc.security,
    source: "DNS TXT",
    meaning: "Tells receiving mail systems how to handle messages that fail authentication.",
    metadata: json(recon.mailSecurity.dmarc),
  });
  for (const finding of recon.mailSecurity.dkim) {
    add({
      section: "email_dns",
      category: "DKIM",
      name: finding.selector,
      value: finding.value,
      status: finding.revoked ? "revoked" : "active",
      source: "DNS TXT",
      query: finding.query,
      meaning: "A published DKIM selector used to verify signed outbound email.",
      metadata: json({ ...finding, publicKey: finding.publicKey ? "<present>" : null }),
    });
  }

  if (recon.website) {
    add({
      section: "website_history",
      category: "website",
      name: recon.website.pageTitle ?? "Website response",
      value: recon.website.finalUrl ?? recon.website.requestedUrl,
      status: recon.website.status,
      source:
        recon.website.source === "spider-rendered"
          ? "Spider rendered public HTTPS"
          : "direct public HTTPS",
      meaning: "The initial public webpage response inspected by SenderStack.",
      first_seen: recon.website.scannedAt,
      last_seen: recon.website.scannedAt,
      metadata: json(recon.website),
    });
  }

  for (const host of recon.publicIntelligence.subdomains) {
    add({
      section: "subdomains_certificates",
      category: "subdomain",
      name: host.hostname,
      value: host.cname ?? host.addresses.join(" · "),
      status: host.sensitive ? "sensitive name" : "observed",
      source: host.source,
      meaning: "A hostname beneath the scanned domain observed in public certificate or DNS data.",
      first_seen: host.firstSeen ?? "",
      last_seen: host.lastSeen ?? "",
      metadata: json(host),
    });
  }
  for (const certificate of recon.publicIntelligence.certificates) {
    add({
      section: "subdomains_certificates",
      category: "certificate",
      name: certificate.subject ?? "TLS certificate",
      value: certificate.issuer ?? "",
      status: certificate.grade ?? "",
      source: certificate.source,
      meaning: "Publicly observable certificate or cached TLS assessment data.",
      metadata: json(certificate),
    });
  }
  for (const network of recon.publicIntelligence.asns) {
    add({
      section: "infrastructure_registration",
      category: "network",
      name: network.asn,
      value: `${network.prefix} · ${network.orgName}`,
      status: network.classification,
      source: "RIPE Stat and RDAP",
      meaning: "The public network announcing an IP address used by this domain.",
      metadata: json(network),
    });
  }
  if (recon.publicIntelligence.whois) {
    const whois = recon.publicIntelligence.whois;
    add({
      section: "infrastructure_registration",
      category: "registration",
      name: whois.registrar ?? "Domain registration",
      value: whois.organization ?? "",
      source: "RDAP",
      meaning: "Public domain registration metadata.",
      first_seen: whois.createdAt ?? "",
      last_seen: whois.updatedAt ?? "",
      metadata: json(whois),
    });
  }
  for (const item of recon.publicIntelligence.packages) {
    add({
      section: "infrastructure_registration",
      category: "package",
      name: item.name,
      value: item.sourceUrl,
      source: item.ecosystem,
      meaning: "A public package record whose parsed ownership metadata references the scanned domain.",
      metadata: json(item),
    });
  }
  for (const item of recon.publicIntelligence.vulnerabilities) {
    add({
      section: "security",
      category: "vulnerability lead",
      name: item.cveId,
      value: item.matchedTechnology,
      severity: item.cvssScore === null ? "" : `CVSS ${item.cvssScore}`,
      source: "NVD",
      meaning: item.description,
      metadata: json(item),
    });
  }

  const web = recon.publicIntelligence.web;
  if (web.retrieval) {
    add({
      section: "website_history",
      category: "website retrieval coverage",
      name:
        web.retrieval.coverage === "spider-rendered"
          ? "Rendered fallback recovered"
          : "Website retrieval coverage",
      value: web.retrieval.coverage,
      status: web.retrieval.spider.outcome,
      source: web.retrieval.spider.source,
      meaning:
        "Explains whether website evidence came from direct HTTPS, one cost-capped Spider-rendered page, or remained unavailable.",
      first_seen: web.retrieval.spider.checkedAt,
      last_seen: web.retrieval.spider.checkedAt,
      metadata: json(web.retrieval),
    });
  }
  for (const request of web.networkRequests ?? []) {
    add({
      section: "website_history",
      category: "rendered network request",
      name: `${request.method} ${request.host}`,
      value: request.urlTemplate,
      status:
        request.statusCode === null ? "" : `HTTP ${request.statusCode}`,
      source: "Spider rendered browser network",
      meaning:
        "A normalized request observed while the public page rendered. Query and payload values, cookies, authorization data, and response bodies were discarded.",
      first_seen: request.firstSeenAt,
      last_seen: request.lastSeenAt,
      metadata: json(request),
    });
  }
  for (const path of web.paths) {
    add({
      section: "security",
      category: "public path",
      name: path.path,
      value: path.contentType ?? "",
      status: String(path.statusCode),
      source: "HTTPS HEAD",
      query: `HEAD https://${recon.checkedDomain}${path.path}`,
      meaning: "A response distinct from the random not-found baseline; it is not proof of a vulnerability.",
      metadata: json(path),
    });
  }
  for (const [name, value] of Object.entries(web.headers)) {
    add({
      section: "website_history",
      category: "response header",
      name,
      value,
      source: "public HTTPS",
      meaning: "A response header observed on the public webpage.",
    });
  }
  for (const value of web.analyticsIds) {
    add({
      section: "tracking_pixels",
      category: "analytics identifier",
      name: value,
      value,
      source: "public HTML or JavaScript",
      meaning: "An analytics or advertising identifier visible in public page assets.",
    });
  }
  if ((web.apiSurface?.length ?? 0) > 0) {
    for (const endpoint of web.apiSurface ?? []) {
      add({
        section: "website_history",
        category: "API endpoint",
        name: `${endpoint.method ?? endpoint.protocol.toUpperCase()} ${endpoint.urlTemplate}`,
        value: endpoint.urlTemplate,
        status: endpoint.firstParty ? "first party" : "third party",
        confidence: endpoint.confidence,
        source: [
          ...new Set(endpoint.sources.map((source) => source.sourceType)),
        ].join(", "),
        query: [
          ...new Set(endpoint.sources.map((source) => source.sourceUrl)),
        ].join(" | "),
        meaning:
          "A public client-side endpoint or documented API operation. Payload values and credentials are redacted.",
        first_seen: endpoint.firstSeenAt,
        last_seen: endpoint.lastSeenAt,
        metadata: json(endpoint),
      });
    }
  } else {
    addStringRows(add, "website_history", "API endpoint", web.apiEndpoints);
  }
  addStringRows(add, "website_history", "Cookie name", web.cookieNames);
  addStringRows(add, "website_history", "Script source", web.scriptSources);
  addStringRows(add, "website_history", "robots.txt path", web.robotsPaths);
  addStringRows(add, "website_history", "Sitemap URL", web.sitemapUrls);
  addStringRows(add, "website_history", "Language version", web.hreflangs);
  addStringRows(
    add,
    "website_history",
    "Inspected page",
    web.scannedPages ?? [],
  );
  if (web.jsAnalysis) {
    add({
      section: "website_history",
      category: "JavaScript analysis coverage",
      name: "Bounded dependency traversal",
      value: `${web.jsAnalysis.fetchedScriptCount} scripts · ${web.jsAnalysis.bytesInspected} bytes`,
      status: web.jsAnalysis.truncated ? "budget reached" : "complete",
      source: "public JavaScript",
      meaning:
        "Coverage metadata for public JavaScript resources read without executing page code.",
      metadata: json(web.jsAnalysis),
    });
  }
  for (const [name, value] of Object.entries(web.metadata)) {
    add({
      section: "website_history",
      category: "page metadata",
      name,
      value,
      source: "public HTML",
      meaning: "Metadata published in the public webpage.",
    });
  }
  if (web.faviconHash !== null) {
    add({
      section: "website_history",
      category: "favicon",
      name: "Shodan-compatible favicon hash",
      value: String(web.faviconHash),
      source: "public HTTPS",
      meaning: "A locally calculated fingerprint for comparing identical favicon assets.",
    });
  }

  for (const item of recon.publicIntelligence.historicalUrls) {
    add({
      section: "website_history",
      category: "archived URL",
      name: item.url,
      value: item.url,
      status: item.statusCode === null ? "" : String(item.statusCode),
      source: "Wayback CDX",
      meaning: "A URL previously observed by the public web archive; it may no longer exist.",
      first_seen: item.firstSeen ?? "",
      last_seen: item.lastSeen ?? "",
      metadata: json(item),
    });
  }
  for (const item of recon.publicIntelligence.passiveDns ?? []) {
    add({
      section: "email_dns",
      category: "passive DNS history",
      name: item.hostname,
      value: item.value,
      status:
        item.currentlyPresent === null
          ? "historical observation"
          : item.currentlyPresent
            ? "observed now"
            : "historical only",
      source: item.sources.join(" · "),
      query: `${item.recordType} ${item.hostname}`,
      meaning:
        "A DNS answer recorded by SenderStack during a completed scan stage.",
      first_seen: item.firstSeen,
      last_seen: item.lastSeen,
      metadata: json({ recordType: item.recordType, ttlSeconds: item.ttl }),
    });
  }
  for (const item of recon.publicIntelligence.subdomainHistory ?? []) {
    add({
      section: "subdomains_certificates",
      category: "subdomain history",
      name: item.hostname,
      status:
        item.currentlyPresent === null
          ? "historical observation"
          : item.currentlyPresent
            ? "observed now"
            : "historical only",
      source: item.sources.join(" · "),
      meaning:
        "A hostname retained in SenderStack's global index from exact public evidence.",
      first_seen: item.firstSeen,
      last_seen: item.lastSeen,
      metadata: json(item),
    });
  }
  for (const item of recon.publicIntelligence.relatedDomains ?? []) {
    add({
      section: "tracking_pixels",
      category: "related domain correlation",
      name: item.domain,
      value: item.analyticsId,
      status: item.confidence,
      confidence: item.confidence,
      source: item.analyticsType,
      meaning: item.explanation,
      first_seen: item.firstSeen,
      last_seen: item.lastSeen,
      metadata: json(item),
    });
  }
  for (const item of recon.publicIntelligence.technologyHistory ?? []) {
    add({
      section: "technology",
      category: "technology history",
      name: item.technologyName,
      value: item.technologyId,
      status: item.active ? "observed now" : "historical only",
      source: item.source,
      meaning:
        "First and last observation dates in SenderStack's saved technology index.",
      first_seen: item.firstSeen,
      last_seen: item.lastSeen,
      metadata: json({ evidence: item.evidence }),
    });
  }
  for (const item of recon.publicIntelligence.changeHistory ?? []) {
    add({
      section: "scan_context",
      category: "change history",
      name: item.changeType,
      value: item.description,
      source: "saved scan comparison",
      last_seen: item.detectedAt,
      metadata: json({
        currentCheckId: item.currentCheckId,
        previousCheckId: item.previousCheckId,
      }),
    });
  }
  for (const item of recon.publicIntelligence.unknownFingerprints) {
    add({
      section: "scan_context",
      category: "uncatalogued fingerprint",
      name: item.fingerprintType,
      value: item.value,
      source: "SenderStack learning queue",
      meaning: "A repeatable public signal that has not yet been verified as a provider rule.",
      metadata: json(item),
    });
  }
  for (const change of recon.changes) {
    add({
      section: "scan_context",
      category: "change",
      name: change.changeType,
      value: change.description,
      status: change.state ?? "changed",
      confidence: change.confidence ?? "",
      source: "scan comparison",
      meaning: "Difference between the current and previous completed scans.",
      metadata: json({
        after: change.after,
        before: change.before,
        entityId: change.entityId,
        entityName: change.entityName,
        observedAt: change.observedAt,
      }),
    });
  }
  for (const warning of recon.warnings) {
    const classified = classifyWarning(warning);
    add({
      section: "scan_context",
      category: `warning:${classified.category}`,
      name: "Scan note",
      value: warning,
      source: "scanner",
      meaning: classified.impact,
      metadata: json({ retryable: classified.retryable }),
    });
  }

  add({
    section: "scan_context",
    category: "business profile",
    name: recon.businessProfile.companyStage,
    value: recon.businessProfile.businessModel.join(" · "),
    status: recon.businessProfile.techSophistication,
    source: "evidence synthesis",
    meaning: "A conservative interpretation of co-occurring public technology signals.",
    metadata: json(recon.businessProfile),
  });
  add({
    section: "scan_context",
    category: "maturity",
    name: recon.maturityAssessment.overallMaturity,
    value: recon.maturityAssessment.signals.join(" · "),
    status: recon.maturityAssessment.securityMaturity,
    source: "evidence synthesis",
    meaning: "A directional maturity assessment derived from the published technical footprint.",
    metadata: json(recon.maturityAssessment),
  });
  add({
    section: "scan_context",
    category: "coverage",
    name: "Completed scan stages",
    value: `${recon.coverage.completedStages.length}/${recon.coverage.requestedStages}`,
    status: recon.status,
    source: "scanner",
    meaning: "The public-data stages completed for this saved result.",
    metadata: json(recon.coverage),
  });
}

function addStringRows(
  add: (row: Partial<CsvRow>) => void,
  section: string,
  category: string,
  values: string[],
) {
  for (const value of values) {
    add({
      section,
      category,
      name: value,
      value,
      source: "public web evidence",
      meaning: `${category} observed in the public website data.`,
    });
  }
}

function normalizeEvidence(
  evidence: SpfEvidence | TechnologyEvidence,
): {
  confidence: string;
  meaning: string;
  query: string;
  source: string;
  value: string;
} {
  if ("signal" in evidence) {
    return {
      confidence: evidence.confidence,
      meaning: evidence.meaning,
      query: evidence.query,
      source: evidence.signal,
      value: evidence.value,
    };
  }
  return {
    confidence: "confirmed",
    meaning: "The provider appears in the recursively resolved SPF authorization path.",
    query: evidence.sourceDomain,
    source: evidence.mechanism,
    value: evidence.targetDomain,
  };
}

function currentRecon(value: unknown): ReconResult | null {
  if (
    value &&
    typeof value === "object" &&
    "schemaVersion" in value &&
    (value.schemaVersion === 4 ||
      value.schemaVersion === 5 ||
      value.schemaVersion === 6 ||
      value.schemaVersion === 7)
  ) {
    return value as ReconResult;
  }
  return null;
}

function csvCell(value: string): string {
  return `"${value.replaceAll('"', '""')}"`;
}

function humanize(value: string): string {
  return value.replace(/([a-z])([A-Z])/g, "$1 $2").replaceAll("_", " ");
}

function exportSectionForTool(category: string): string {
  if (category === "Security") return "security";
  if (
    category === "A/B testing" ||
    category === "Advertising" ||
    category === "Analytics" ||
    category === "Personalization"
  ) {
    return "tracking_pixels";
  }
  return "technology";
}

function json(value: unknown): string {
  return JSON.stringify(value);
}
