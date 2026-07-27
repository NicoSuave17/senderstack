import {
  CO_OCCURRENCE_RULES,
  mergeTechnologies,
  technologyFromEvidence,
} from "./catalog";
import { combinedWeb } from "./intelligence";
import type {
  BusinessProfile,
  DetectedTechnology,
  DnsQueryResult,
  DnsRecord,
  DnssecReport,
  Grade,
  MailSecurityReport,
  MaturityAssessment,
  PublicIntelligence,
  ReconStageId,
  ReconStageResult,
  SecurityPosture,
  SpfPosture,
  TechnologyCategory,
} from "./types";
import type { SpfResolution } from "@/lib/spf/resolver";

type SynthesisInput = {
  dnssec: DnssecReport;
  domain: string;
  foundation: DnsQueryResult[];
  mailSecurity: MailSecurityReport;
  spf: SpfResolution;
  spfPosture: SpfPosture;
  stageResults: Partial<Record<ReconStageId, ReconStageResult>>;
  technologies: DetectedTechnology[];
};

export function synthesizePublicIntelligence(
  input: SynthesisInput,
): {
  businessProfile: BusinessProfile;
  maturityAssessment: MaturityAssessment;
  publicIntelligence: PublicIntelligence;
  securityPosture: SecurityPosture;
  technologies: DetectedTechnology[];
} {
  const publicIntelligence = mergeIntelligence(input.stageResults);
  const deepFindings = [
    ...analyzeTtl(input.domain, input.foundation),
    ...analyzeIpv6(input.domain, input.foundation),
    ...analyzeCaa(input.domain, input.foundation),
    ...analyzeNaming(publicIntelligence.subdomains),
  ];
  const technologies = mergeTechnologies(
    input.technologies,
    deepFindings,
    inferCoOccurrences(input.technologies),
  );
  const securityPosture = buildSecurityPosture({
    ...input,
    publicIntelligence,
    technologies,
  });
  const businessProfile = buildBusinessProfile(
    technologies,
    publicIntelligence,
  );
  const maturityAssessment = buildMaturityAssessment(
    technologies,
    input,
    securityPosture,
  );
  return {
    businessProfile,
    maturityAssessment,
    publicIntelligence,
    securityPosture,
    technologies,
  };
}

function mergeIntelligence(
  stages: Partial<Record<ReconStageId, ReconStageResult>>,
): PublicIntelligence {
  const fragments = Object.values(stages)
    .map((stage) => stage?.intelligence)
    .filter(Boolean);
  return {
    asns: dedupe(
      fragments.flatMap((item) => item?.asns ?? []),
      (item) => `${item.asn}:${item.prefix}`,
    ),
    certificates: dedupe(
      fragments.flatMap((item) => item?.certificates ?? []),
      (item) => `${item.source}:${item.subject}:${item.expiresAt}`,
    ),
    changeHistory: dedupe(
      fragments.flatMap((item) => item?.changeHistory ?? []),
      (item) => `${item.currentCheckId}:${item.changeType}:${item.description}`,
    ),
    historicalUrls: dedupe(
      fragments.flatMap((item) => item?.historicalUrls ?? []),
      (item) => item.url,
    ),
    passiveDns: dedupe(
      fragments.flatMap((item) => item?.passiveDns ?? []),
      (item) => `${item.hostname}:${item.recordType}:${item.value}`,
    ),
    packages: dedupe(
      fragments.flatMap((item) => item?.packages ?? []),
      (item) => `${item.ecosystem}:${item.name}`,
    ),
    relatedDomains: dedupe(
      fragments.flatMap((item) => item?.relatedDomains ?? []),
      (item) => `${item.domain}:${item.analyticsId}`,
    ),
    subdomains: dedupe(
      fragments.flatMap((item) => item?.subdomains ?? []),
      (item) => item.hostname,
    ),
    subdomainHistory: dedupe(
      fragments.flatMap((item) => item?.subdomainHistory ?? []),
      (item) => item.hostname,
    ),
    technologyHistory: dedupe(
      fragments.flatMap((item) => item?.technologyHistory ?? []),
      (item) => item.technologyId,
    ),
    unknownFingerprints: dedupe(
      fragments.flatMap((item) => item?.unknownFingerprints ?? []),
      (item) => `${item.fingerprintType}:${item.value}`,
    ),
    vulnerabilities: dedupe(
      fragments.flatMap((item) => item?.vulnerabilities ?? []),
      (item) => `${item.cveId}:${item.matchedTechnology}`,
    ),
    web: combinedWeb(stages),
    whois:
      fragments.map((item) => item?.whois).find((item) => item !== undefined) ??
      null,
  };
}

function analyzeTtl(
  domain: string,
  queries: DnsQueryResult[],
): DetectedTechnology[] {
  const records = queries.flatMap((query) => query.records);
  const findings: DetectedTechnology[] = [];
  const addressRecords = records.filter(
    (record) => record.type === "A" || record.type === "AAAA",
  );
  const low = addressRecords.filter((record) => record.ttl <= 300);
  const high = records.filter((record) => record.ttl >= 86_400);
  if (low.length > 0) {
    findings.push(
      infrastructureFinding(
        "low-dns-ttl",
        "Low DNS TTL",
        "Address records use a TTL of five minutes or less.",
        "informational",
        {
          confidence: "indicative",
          match: `TTL ${Math.min(...low.map((record) => record.ttl))}`,
          meaning:
            "Low TTLs commonly support CDN routing, load balancing, or active failover; they do not identify a specific provider.",
          query: domain,
          recordType: low[0].type === "AAAA" ? "AAAA" : "A",
          signal: "ttl",
          value: low.map(recordSummary).join(", "),
        },
      ),
    );
  }
  if (high.length > 0) {
    findings.push(
      infrastructureFinding(
        "high-dns-ttl",
        "High DNS TTL",
        "One or more DNS records use a TTL of at least 24 hours.",
        "informational",
        {
          confidence: "indicative",
          match: `TTL ${Math.max(...high.map((record) => record.ttl))}`,
          meaning:
            "Long caching can indicate stable infrastructure but slows emergency DNS changes.",
          query: domain,
          recordType: supportedRecordType(high[0]),
          signal: "ttl",
          value: high.slice(0, 10).map(recordSummary).join(", "),
        },
      ),
    );
  }
  const ttls = new Set(records.map((record) => record.ttl));
  if (ttls.size >= 5) {
    findings.push(
      infrastructureFinding(
        "mixed-dns-ttl",
        "Mixed DNS TTL strategy",
        "The zone publishes five or more distinct TTL values.",
        "informational",
        {
          confidence: "indicative",
          match: `${ttls.size} TTL values`,
          meaning:
            "Different TTL strategies can reflect a mixture of managed providers and operational requirements.",
          query: domain,
          recordType: "API",
          signal: "ttl",
          value: [...ttls].sort((left, right) => left - right).join(", "),
        },
      ),
    );
  }
  return findings;
}

function analyzeIpv6(
  domain: string,
  queries: DnsQueryResult[],
): DetectedTechnology[] {
  const ipv4 = recordsOfType(queries, "A");
  const ipv6 = recordsOfType(queries, "AAAA");
  if (ipv6.length > 0) {
    return [
      infrastructureFinding(
        "ipv6-supported",
        "IPv6 supported",
        "The apex publishes one or more IPv6 addresses.",
        "informational",
        {
          confidence: "confirmed",
          match: "AAAA",
          meaning:
            ipv4.length > 0
              ? "The domain is dual-stack with both IPv4 and IPv6."
              : "The domain currently appears IPv6-only at the apex.",
          query: domain,
          recordType: "AAAA",
          signal: "ipv6",
          value: ipv6.map((record) => record.data).join(", "),
        },
      ),
    ];
  }
  return [
    infrastructureFinding(
      "ipv4-only",
      "No apex IPv6 address",
      "The apex publishes IPv4 but no AAAA record.",
      "low",
      {
        confidence: "confirmed",
        match: "AAAA absent",
        meaning:
          "IPv6 may still be available on other hostnames; this finding describes only the scanned apex.",
        query: domain,
        recordType: "AAAA",
        signal: "ipv6",
        value: ipv4.map((record) => record.data).join(", ") || "no A/AAAA",
      },
    ),
  ];
}

function analyzeCaa(
  domain: string,
  queries: DnsQueryResult[],
): DetectedTechnology[] {
  const caa = recordsOfType(queries, "CAA");
  if (caa.length === 0) {
    return [
      securityFinding(
        "caa-missing",
        "No CAA policy",
        "The apex does not publish a CAA record restricting certificate issuance.",
        "low",
        {
          confidence: "confirmed",
          match: "CAA absent",
          meaning:
            "Any publicly trusted CA may issue after completing its normal domain validation.",
          query: domain,
          recordType: "CAA",
          signal: "caa",
          value: "no CAA records",
        },
      ),
    ];
  }
  return caa.flatMap((record) => {
    if (/\bissuewild\b/i.test(record.data)) {
      return [
        securityFinding(
          "caa-wildcard-issuer",
          "Wildcard certificate issuer authorized",
          "CAA explicitly authorizes wildcard certificate issuance.",
          "informational",
          {
            confidence: "confirmed",
            match: "issuewild",
            meaning: "The zone has an explicit policy for wildcard certificates.",
            query: domain,
            recordType: "CAA",
            signal: "caa",
            value: record.data,
          },
        ),
      ];
    }
    if (/\biodef\b/i.test(record.data)) {
      return [
        securityFinding(
          "caa-incident-contact",
          "CAA incident-reporting contact",
          "CAA publishes a destination for certificate-authority incident reports.",
          "informational",
          {
            confidence: "confirmed",
            match: "iodef",
            meaning: "The contact is intentionally public operational metadata.",
            query: domain,
            recordType: "CAA",
            signal: "caa",
            value: record.data,
          },
        ),
      ];
    }
    return [];
  });
}

function analyzeNaming(
  hosts: PublicIntelligence["subdomains"],
): DetectedTechnology[] {
  const categories: Array<{
    id: string;
    label: string;
    pattern: RegExp;
    severity: "high" | "informational" | "medium";
  }> = [
    {
      id: "sdlc",
      label: "Public SDLC environment",
      pattern: /^(?:dev|stage|staging|qa|test|uat)(?:[-_.]?\d+)?\./i,
      severity: "medium",
    },
    {
      id: "internal",
      label: "Internal-style public hostname",
      pattern: /^(?:internal|intranet|corp)\./i,
      severity: "high",
    },
    {
      id: "cicd",
      label: "Public CI/CD hostname",
      pattern: /^(?:ci|jenkins|gitlab|build)\./i,
      severity: "medium",
    },
    {
      id: "monitoring",
      label: "Public monitoring hostname",
      pattern: /^(?:grafana|kibana|prometheus)\./i,
      severity: "medium",
    },
    {
      id: "remote-access",
      label: "Remote-access hostname",
      pattern: /^(?:vpn|remote|secure)\./i,
      severity: "informational",
    },
  ];
  return categories.flatMap((category) => {
    const matches = hosts.filter((host) => category.pattern.test(host.hostname));
    if (matches.length === 0) return [];
    return [
      securityFinding(
        `naming-${category.id}`,
        category.label,
        "Discovered public hostnames share an infrastructure naming convention.",
        category.severity,
        {
          confidence: matches.some((host) => host.addresses.length > 0 || host.cname)
            ? "strong"
            : "indicative",
          match: category.pattern.source,
          meaning:
            "The names reveal likely service purpose; they do not prove an application is vulnerable or unauthenticated.",
          query: "combined CT and DNS discovery",
          recordType: "API",
          signal: "naming-convention",
          value: matches
            .slice(0, 20)
            .map((host) => host.hostname)
            .join(", "),
        },
      ),
    ];
  });
}

function inferCoOccurrences(
  technologies: DetectedTechnology[],
): DetectedTechnology[] {
  const ids = new Set(technologies.map((technology) => technology.id));
  return CO_OCCURRENCE_RULES.flatMap((rule) => {
    if (!ids.has(rule.triggerTechnologyId) || ids.has(rule.inferredTechnologyId)) {
      return [];
    }
    return [
      technologyFromEvidence(
        {
          category: rule.category,
          description: rule.meaning,
          hasLogin: null,
          homepage: null,
          id: rule.inferredTechnologyId,
          name: rule.inferredName,
        },
        {
          confidence: rule.confidence,
          match: rule.triggerTechnologyId,
          meaning: rule.meaning,
          query: "technology co-occurrence synthesis",
          recordType: "API",
          signal: "metadata",
          value: `trigger=${rule.triggerTechnologyId}`,
        },
      ),
    ];
  });
}

function buildSecurityPosture(
  input: SynthesisInput & {
    publicIntelligence: PublicIntelligence;
    technologies: DetectedTechnology[];
  },
): SecurityPosture {
  const ids = new Set(input.technologies.map((technology) => technology.id));
  const emailFindings: string[] = [];
  let emailScore = 100;
  if (!input.spf.rootRecord) {
    emailScore -= 35;
    emailFindings.push("SPF is missing.");
  } else if (input.spfPosture.allPolicy === "softfail") {
    emailScore -= 10;
    emailFindings.push("SPF ends in softfail.");
  } else if (input.spfPosture.allPolicy !== "hardfail") {
    emailScore -= 25;
    emailFindings.push("SPF does not end in hardfail.");
  }
  if (!input.mailSecurity.dmarc.enabled) {
    emailScore -= 35;
    emailFindings.push("DMARC is missing.");
  } else if (input.mailSecurity.dmarc.policy === "none") {
    emailScore -= 20;
    emailFindings.push("DMARC is monitoring-only.");
  } else if (input.mailSecurity.dmarc.policy === "quarantine") {
    emailScore -= 8;
    emailFindings.push("DMARC uses quarantine rather than reject.");
  }
  if (input.mailSecurity.dkim.length === 0) {
    emailScore -= 15;
    emailFindings.push("No common DKIM selector was observed.");
  }
  if (!input.mailSecurity.mtaSts) {
    emailScore -= 8;
    emailFindings.push("MTA-STS is missing.");
  }
  if (!input.mailSecurity.tlsRpt) {
    emailScore -= 4;
    emailFindings.push("TLS-RPT is missing.");
  }

  const webFindings: string[] = [];
  let webScore = 100;
  for (const [id, deduction, label] of [
    ["missing-hsts", 25, "HSTS is missing."],
    ["missing-csp", 25, "Content Security Policy is missing."],
    ["missing-frame-protection", 10, "Frame protection is missing."],
    ["missing-nosniff", 8, "MIME sniffing protection is missing."],
    ["missing-referrer-policy", 8, "Referrer-Policy is missing."],
  ] as const) {
    if (!ids.has(id)) continue;
    webScore -= deduction;
    webFindings.push(label);
  }
  if (input.technologies.some((technology) => technology.id.startsWith("weak-csp-"))) {
    webScore -= 20;
    webFindings.push("CSP contains permissive directives.");
  }

  const dnsFindings: string[] = [];
  let dnsScore =
    input.dnssec.status === "validated"
      ? 100
      : input.dnssec.status === "signed"
        ? 88
        : 65;
  if (input.dnssec.status === "insecure") dnsFindings.push("DNSSEC is not enabled.");
  if (ids.has("caa-missing")) {
    dnsScore -= 10;
    dnsFindings.push("CAA is missing.");
  }
  if (ids.has("wildcard-dns")) {
    dnsScore -= 20;
    dnsFindings.push("Wildcard DNS is configured.");
  }

  const tlsFindings: string[] = [];
  let tlsScore = ids.has("missing-hsts") ? 70 : 92;
  if (input.publicIntelligence.certificates.length === 0) {
    tlsScore -= 10;
    tlsFindings.push("Detailed certificate metadata was unavailable from free cached sources.");
  }
  const weakGrade = input.publicIntelligence.certificates.find((cert) =>
    cert.grade ? !/^A/.test(cert.grade) : false,
  );
  if (weakGrade?.grade) {
    tlsScore -= 20;
    tlsFindings.push(`Cached SSL Labs grade is ${weakGrade.grade}.`);
  }

  const exposureFindings = input.technologies
    .filter(
      (technology) =>
        technology.category === "Security" &&
        (technology.severity === "critical" || technology.severity === "high"),
    )
    .map((technology) => technology.name);
  const exposureScore = Math.max(
    0,
    100 -
      input.technologies.filter((item) => item.severity === "critical").length * 30 -
      input.technologies.filter((item) => item.severity === "high").length * 12,
  );
  const scores = [
    clampScore(emailScore),
    clampScore(webScore),
    clampScore(dnsScore),
    clampScore(tlsScore),
    clampScore(exposureScore),
  ];
  const overall = Math.round(
    scores.reduce((sum, score) => sum + score, 0) / scores.length,
  );
  return {
    dnsSecurity: { findings: dnsFindings, grade: grade(dnsScore) },
    emailSecurity: { findings: emailFindings, grade: grade(emailScore) },
    infrastructureExposure: {
      findings: exposureFindings,
      grade: grade(exposureScore),
    },
    overall: { grade: grade(overall), score: overall },
    tlsSecurity: { findings: tlsFindings, grade: grade(tlsScore) },
    webSecurity: { findings: webFindings, grade: grade(webScore) },
  };
}

function buildBusinessProfile(
  technologies: DetectedTechnology[],
  intelligence: PublicIntelligence,
): BusinessProfile {
  const ids = new Set(technologies.map((technology) => technology.id));
  const categories = new Set(technologies.map((technology) => technology.category));
  const businessModel: string[] = [];
  if (
    ids.has("shopify") ||
    ids.has("bigcommerce") ||
    categories.has("Ecommerce")
  ) {
    businessModel.push("Ecommerce");
  }
  if (
    (ids.has("stripe") || categories.has("Payments")) &&
    (categories.has("Authentication") || intelligence.web.apiEndpoints.length > 0)
  ) {
    businessModel.push("SaaS");
  }
  if (ids.has("wordpress") || categories.has("Blog")) {
    businessModel.push("Media/Publishing");
  }
  if (businessModel.length === 0) businessModel.push("Unclassified");

  const b2b = ids.has("linkedin-insight") || ids.has("hubspot") || ids.has("salesforce");
  const b2c =
    ids.has("meta-pixel") || ids.has("tiktok-pixel") || businessModel.includes("Ecommerce");
  const modern =
    ids.has("vercel") ||
    ids.has("netlify") ||
    ids.has("next-js") ||
    ids.has("next-js-bundle");
  const enterprise =
    ids.has("microsoft-365") &&
    (ids.has("proofpoint") || ids.has("mimecast") || ids.has("azure-ad"));
  return {
    businessModel,
    companyStage: enterprise ? "Enterprise" : modern ? "Growth" : "Undetermined",
    customerType: b2b && b2c ? "B2B2C" : b2b ? "B2B" : b2c ? "B2C" : "Undetermined",
    hiringStatus:
      ids.has("greenhouse") || ids.has("lever") || categories.has("HR & recruiting")
        ? "Hiring infrastructure detected"
        : "No ATS signal detected in scanned evidence",
    keyVendors: technologies
      .filter(
        (technology) =>
          technology.category !== "Security" &&
          technology.homepage !== null,
      )
      .slice(0, 12)
      .map((technology) => technology.name),
    targetMarkets: intelligence.web.hreflangs,
    techSophistication: modern
      ? "Modern cloud-native"
      : ids.has("aws-route-53") || ids.has("cloudflare")
        ? "Modern managed infrastructure"
        : "Mixed or undetermined",
  };
}

function buildMaturityAssessment(
  technologies: DetectedTechnology[],
  input: SynthesisInput,
  security: SecurityPosture,
): MaturityAssessment {
  const ids = new Set(technologies.map((technology) => technology.id));
  const signals: string[] = [];
  const dnsMaturity = ids.has("cloudflare") || ids.has("aws-route-53")
    ? "modern"
    : ids.has("godaddy-dns") || ids.has("namecheap-dns")
      ? "standard"
      : "legacy";
  signals.push(`DNS: ${dnsMaturity}`);
  const hostingMaturity =
    ids.has("vercel") || ids.has("netlify") || ids.has("cloudflare-pages")
      ? "cloud-native"
      : ids.has("aws-cloudfront") ||
          input.foundation.some((query) =>
            query.records.some((record) => /amazonaws|googleusercontent|azure/i.test(record.data)),
          )
        ? "cloud"
        : "traditional";
  signals.push(`Hosting: ${hostingMaturity}`);
  const emailMaturity =
    (ids.has("microsoft-365") || ids.has("google-workspace")) &&
    (ids.has("proofpoint") || ids.has("mimecast")) &&
    input.mailSecurity.dmarc.policy === "reject"
      ? "enterprise"
      : (ids.has("microsoft-365") || ids.has("google-workspace")) &&
          input.mailSecurity.dmarc.enabled
        ? "standard"
        : ids.has("self-hosted-email")
          ? "legacy"
          : "basic";
  signals.push(`Email: ${emailMaturity}`);
  const securityMaturity =
    security.overall.score >= 85
      ? "mature"
      : security.overall.score >= 65
        ? "developing"
        : security.overall.score >= 35
          ? "basic"
          : "none";
  signals.push(`Security score: ${security.overall.score}/100`);
  const devopsMaturity =
    (ids.has("github") || ids.has("gitlab")) &&
    technologies.some((technology) => /ci\/cd|jenkins|build/i.test(technology.name))
      ? "advanced"
      : technologies.some((technology) => /ci\/cd|jenkins|build/i.test(technology.name))
        ? "standard"
        : "unknown";
  const overallMaturity =
    emailMaturity === "enterprise" && securityMaturity === "mature"
      ? "enterprise"
      : technologies.filter(
            (technology) =>
              technology.category !== "Security" &&
              technology.homepage !== null,
          ).length >= 20
        ? "growth"
      : hostingMaturity === "cloud-native" && securityMaturity !== "none"
        ? "growth"
        : hostingMaturity === "cloud-native"
          ? "startup"
          : dnsMaturity === "legacy" && emailMaturity === "legacy"
            ? "legacy"
            : "small-business";
  return {
    devopsMaturity,
    dnsMaturity,
    emailMaturity,
    hostingMaturity,
    overallMaturity,
    securityMaturity,
    signals,
  };
}

function infrastructureFinding(
  id: string,
  name: string,
  description: string,
  severity: "informational" | "low",
  evidence: DetectedTechnology["evidence"][number],
): DetectedTechnology {
  return technologyFromEvidence(
    {
      category: "Cloud & infrastructure",
      description,
      hasLogin: null,
      homepage: null,
      id,
      name,
      severity,
    },
    evidence,
  );
}

function securityFinding(
  id: string,
  name: string,
  description: string,
  severity: "high" | "informational" | "low" | "medium",
  evidence: DetectedTechnology["evidence"][number],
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
    evidence,
  );
}

function recordsOfType(
  queries: DnsQueryResult[],
  type: DnsRecord["type"],
): DnsRecord[] {
  return queries.flatMap((query) =>
    query.records.filter((record) => record.type === type),
  );
}

function recordSummary(record: DnsRecord): string {
  return `${record.type} ${record.data} (${record.ttl}s)`;
}

function supportedRecordType(
  record: DnsRecord,
): DetectedTechnology["evidence"][number]["recordType"] {
  switch (record.type) {
    case "A":
    case "AAAA":
    case "CAA":
    case "CNAME":
    case "MX":
    case "NSEC":
    case "NSEC3":
    case "NS":
    case "SRV":
    case "TXT":
      return record.type;
    default:
      return "API";
  }
}

function grade(score: number): Grade {
  const normalized = clampScore(score);
  if (normalized >= 90) return "A";
  if (normalized >= 80) return "B";
  if (normalized >= 70) return "C";
  if (normalized >= 55) return "D";
  return "F";
}

function clampScore(score: number): number {
  return Math.max(0, Math.min(100, Math.round(score)));
}

function dedupe<T>(values: T[], key: (value: T) => string): T[] {
  const seen = new Set<string>();
  return values.filter((value) => {
    const id = key(value);
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

export type CoOccurrenceRuleShape = {
  category: TechnologyCategory;
};
