import type {
  Confidence,
  DnsQueryResult,
  Grade,
  ReconResult,
  Severity,
} from "@/lib/recon/types";

export type ReportFinding = {
  action: string | null;
  category:
    | "collection"
    | "dns"
    | "email"
    | "exposure"
    | "tls"
    | "web";
  confidence: Confidence;
  evidence: string[];
  id: string;
  severity: Severity;
  summary: string;
  title: string;
};

export type WarningCategory =
  | "collection"
  | "configuration"
  | "other"
  | "safety"
  | "suppression";

export type ClassifiedWarning = {
  category: WarningCategory;
  impact: string;
  message: string;
  retryable: boolean;
};

export type WarningGroup = {
  category: WarningCategory;
  impact: string;
  items: ClassifiedWarning[];
  label: string;
};

export type DnsCoverageRow = {
  answeredOwners: number;
  answerRecords: number;
  attemptedOwners: number;
  authenticatedOwners: number;
  authorityRecords: number;
  type: string;
};

export type ScriptHostSummary = {
  firstParty: boolean;
  host: string;
  references: number;
};

const WARNING_META: Record<
  WarningCategory,
  { impact: string; label: string }
> = {
  collection: {
    impact:
      "One or more external sources did not return complete data. Absence claims may be incomplete.",
    label: "Source availability",
  },
  configuration: {
    impact:
      "A publicly observed domain or mail configuration deserves attention.",
    label: "Domain configuration",
  },
  other: {
    impact:
      "The scanner retained this note because it may affect interpretation.",
    label: "Other scan notes",
  },
  safety: {
    impact:
      "A bounded scanner limit was reached. The retained result is safe but may be partial.",
    label: "Safety limits",
  },
  suppression: {
    impact:
      "Potentially misleading results were intentionally excluded from the report.",
    label: "Noise suppression",
  },
};

const COLLECTION_LIMIT =
  /\b(?:abort|failed|failure|rate.?limit|timed?\s*out|timeout|unavailable|upstream|http\s+(?:408|425|429|5\d\d))\b/i;

export function classifyWarning(message: string): ClassifiedWarning {
  const normalized = message.trim();
  let category: WarningCategory = "other";

  if (
    /\b(?:wildcard|suppressed|ignored|excluded|lookalike|soft[- ]?404)\b/i.test(
      normalized,
    )
  ) {
    category = "suppression";
  } else if (
    /\b(?:limit|maximum|max questions|stopped after|cap reached|bounded)\b/i.test(
      normalized,
    )
  ) {
    category = "safety";
  } else if (COLLECTION_LIMIT.test(normalized)) {
    category = "collection";
  } else if (
    /^(?:No |Missing )|\b(?:not enabled|not published|policy uses|SPF policy|DMARC policy|DNSSEC)\b/i.test(
      normalized,
    )
  ) {
    category = "configuration";
  }

  return {
    category,
    impact: WARNING_META[category].impact,
    message: normalized,
    retryable: category === "collection",
  };
}

export function groupWarnings(warnings: readonly string[]): WarningGroup[] {
  const grouped = new Map<WarningCategory, ClassifiedWarning[]>();
  for (const message of [...new Set(warnings.map((item) => item.trim()))]) {
    if (!message) continue;
    const warning = classifyWarning(message);
    const current = grouped.get(warning.category) ?? [];
    current.push(warning);
    grouped.set(warning.category, current);
  }

  const order: WarningCategory[] = [
    "configuration",
    "collection",
    "safety",
    "suppression",
    "other",
  ];
  return order.flatMap((category) => {
    const items = grouped.get(category);
    if (!items?.length) return [];
    return [
      {
        category,
        impact: WARNING_META[category].impact,
        items,
        label: WARNING_META[category].label,
      },
    ];
  });
}

export function hasIncompleteCollection(result: ReconResult): boolean {
  return result.warnings.some(
    (warning) => classifyWarning(warning).category === "collection",
  );
}

export function buildExecutiveFindings(
  result: ReconResult,
): ReportFinding[] {
  const findings: ReportFinding[] = [];
  const posture = [
    {
      action:
        "Review the published SPF, DKIM, DMARC, MTA-STS, and TLS reporting controls.",
      category: "email" as const,
      grade: result.securityPosture.emailSecurity.grade,
      id: "email-security",
      items: result.securityPosture.emailSecurity.findings,
      title: "Email authentication",
    },
    {
      action:
        "Review DNSSEC, CAA, wildcard records, and authoritative DNS configuration.",
      category: "dns" as const,
      grade: result.securityPosture.dnsSecurity.grade,
      id: "dns-security",
      items: result.securityPosture.dnsSecurity.findings,
      title: "DNS security",
    },
    {
      action:
        "Review missing response headers and confirm the intended browser security policy.",
      category: "web" as const,
      grade: result.securityPosture.webSecurity.grade,
      id: "web-security",
      items: result.securityPosture.webSecurity.findings,
      title: "Web security",
    },
    {
      action:
        "Review certificate coverage, cached TLS observations, and transport policy.",
      category: "tls" as const,
      grade: result.securityPosture.tlsSecurity.grade,
      id: "tls-security",
      items: result.securityPosture.tlsSecurity.findings,
      title: "TLS posture",
    },
    {
      action:
        "Validate high-severity public exposure leads before treating them as confirmed vulnerabilities.",
      category: "exposure" as const,
      grade: result.securityPosture.infrastructureExposure.grade,
      id: "infrastructure-exposure",
      items: result.securityPosture.infrastructureExposure.findings,
      title: "Public exposure",
    },
  ];

  for (const section of posture) {
    if (section.items.length === 0 && section.grade === "A") continue;
    findings.push({
      action: section.action,
      category: section.category,
      confidence: "strong",
      evidence: section.items,
      id: section.id,
      severity: severityForGrade(section.grade),
      summary:
        section.items[0] ??
        `The current evidence produced a ${section.grade} grade for this area.`,
      title: section.title,
    });
  }

  const confirmedPaths = result.publicIntelligence.web.paths.filter(
    (path) => path.statusCode >= 200 && path.statusCode < 300,
  );
  const blockedPaths = result.publicIntelligence.web.paths.filter(
    (path) => path.statusCode === 401 || path.statusCode === 403,
  );
  if (confirmedPaths.length > 0) {
    findings.push({
      action:
        "Open each reachable path and verify that its content is intentionally public.",
      category: "exposure",
      confidence: "strong",
      evidence: confirmedPaths.map(
        (path) => `${path.path} returned HTTP ${path.statusCode}`,
      ),
      id: "reachable-public-paths",
      severity: "medium",
      summary: `${confirmedPaths.length} curated path${confirmedPaths.length === 1 ? "" : "s"} returned public content.`,
      title: "Reachable public paths",
    });
  }
  if (blockedPaths.length > 0) {
    findings.push({
      action:
        "Treat these as blocked probe signals unless another source confirms that the resources exist.",
      category: "exposure",
      confidence: "indicative",
      evidence: blockedPaths.map(
        (path) => `${path.path} returned HTTP ${path.statusCode}`,
      ),
      id: "blocked-path-signals",
      severity: "informational",
      summary: `${blockedPaths.length} path probe${blockedPaths.length === 1 ? "" : "s"} triggered an authentication or access-control response.`,
      title: "Blocked path signals",
    });
  }

  if (hasIncompleteCollection(result)) {
    findings.push({
      action:
        "Recheck the domain before interpreting missing or removed observations.",
      category: "collection",
      confidence: "confirmed",
      evidence: result.warnings.filter(
        (warning) => classifyWarning(warning).category === "collection",
      ),
      id: "partial-collection",
      severity: "informational",
      summary:
        "At least one external source was incomplete during this scan, so absence claims are limited.",
      title: "Partial source coverage",
    });
  }

  return dedupeFindings(findings).sort(
    (left, right) =>
      severityRank(right.severity) - severityRank(left.severity) ||
      left.title.localeCompare(right.title),
  );
}

export function summarizeDnsCoverage(
  queries: readonly DnsQueryResult[],
): DnsCoverageRow[] {
  const grouped = new Map<string, DnsCoverageRow>();
  for (const query of queries) {
    const row = grouped.get(query.type) ?? {
      answeredOwners: 0,
      answerRecords: 0,
      attemptedOwners: 0,
      authenticatedOwners: 0,
      authorityRecords: 0,
      type: query.type,
    };
    row.attemptedOwners += 1;
    if (query.records.length > 0) row.answeredOwners += 1;
    if (query.authenticatedData) row.authenticatedOwners += 1;
    row.answerRecords += query.records.length;
    row.authorityRecords += query.authorityRecords.length;
    grouped.set(query.type, row);
  }
  return [...grouped.values()].sort(
    (left, right) =>
      right.answerRecords - left.answerRecords ||
      left.type.localeCompare(right.type),
  );
}

export function summarizeScriptHosts(
  values: readonly string[],
  domain: string,
): ScriptHostSummary[] {
  const normalizedDomain = domain.toLowerCase().replace(/\.$/, "");
  const grouped = new Map<string, ScriptHostSummary>();
  for (const value of values) {
    const host = urlHost(value);
    if (!host) continue;
    const current = grouped.get(host) ?? {
      firstParty:
        host === normalizedDomain || host.endsWith(`.${normalizedDomain}`),
      host,
      references: 0,
    };
    current.references += 1;
    grouped.set(host, current);
  }
  return [...grouped.values()].sort(
    (left, right) =>
      Number(left.firstParty) - Number(right.firstParty) ||
      right.references - left.references ||
      left.host.localeCompare(right.host),
  );
}

function urlHost(value: string): string | null {
  try {
    return new URL(value).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
}

function severityForGrade(grade: Grade): Severity {
  if (grade === "F" || grade === "D") return "high";
  if (grade === "C") return "medium";
  if (grade === "B") return "low";
  return "informational";
}

function severityRank(severity: Severity): number {
  switch (severity) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    default:
      return 1;
  }
}

function dedupeFindings(findings: ReportFinding[]): ReportFinding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    if (seen.has(finding.id)) return false;
    seen.add(finding.id);
    return true;
  });
}
