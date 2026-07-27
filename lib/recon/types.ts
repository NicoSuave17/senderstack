import type { SpfResolution } from "@/lib/spf/resolver";

export type ReconStatus = "error" | "healthy" | "warning";

export type Confidence = "confirmed" | "strong" | "indicative";

export type TechnologyCategory =
  | "A/B testing"
  | "Advertising"
  | "Analytics"
  | "Authentication"
  | "Blog"
  | "CDN"
  | "Certificate authority"
  | "CMS"
  | "Cloud & infrastructure"
  | "Collaboration"
  | "Communications"
  | "Community"
  | "CRM & marketing"
  | "Design"
  | "Documentation"
  | "Ecommerce"
  | "Education"
  | "Email delivery"
  | "Email hosting"
  | "Email security"
  | "Error tracking"
  | "eSignature"
  | "File storage"
  | "Forms"
  | "Helpdesk"
  | "Hosting"
  | "HR & recruiting"
  | "Monitoring"
  | "Payments"
  | "Personalization"
  | "Productivity suite"
  | "Push notifications"
  | "Realtime"
  | "Reviews"
  | "Scheduling"
  | "Search"
  | "Search & webmaster"
  | "Security"
  | "Social media"
  | "Status page"
  | "Subscriptions"
  | "Video"
  | "Web framework";

export type TechnologyEvidence = {
  confidence: Confidence;
  match: string;
  meaning: string;
  query: string;
  recordType:
    | "A"
    | "AAAA"
    | "CAA"
    | "CNAME"
    | "MX"
    | "NS"
    | "SRV"
    | "TXT"
    | "HTML"
    | "HTTP";
  signal:
    | "caa"
    | "cname"
    | "dkim"
    | "embedded-resource"
    | "header"
    | "inline-script"
    | "ip"
    | "markup"
    | "mx"
    | "ns"
    | "script-src"
    | "spf"
    | "srv"
    | "txt";
  value: string;
};

export type DetectedTechnology = {
  category: TechnologyCategory;
  description: string;
  evidence: TechnologyEvidence[];
  hasLogin: boolean | null;
  homepage: string | null;
  id: string;
  name: string;
};

export type DnsRecordType =
  | "A"
  | "AAAA"
  | "CAA"
  | "CNAME"
  | "DNSKEY"
  | "DS"
  | "HTTPS"
  | "MX"
  | "NAPTR"
  | "NS"
  | "SOA"
  | "SRV"
  | "SVCB"
  | "TLSA"
  | "TXT";

export type DnsRecord = {
  data: string;
  name: string;
  ttl: number;
  type: DnsRecordType;
};

export type DnsQueryResult = {
  authenticatedData: boolean;
  name: string;
  records: DnsRecord[];
  responseCode: number;
  type: DnsRecordType;
};

export type DmarcReport = {
  adkim: "relaxed" | "strict";
  aspf: "relaxed" | "strict";
  enabled: boolean;
  fo: string[];
  np: string | null;
  pct: number;
  policy: "none" | "quarantine" | "reject" | null;
  record: string | null;
  rua: string[];
  ruf: string[];
  security: "missing" | "monitoring" | "moderate" | "strict";
  subdomainPolicy: "none" | "quarantine" | "reject" | null;
};

export type DkimFinding = {
  flags: string[];
  granularity: string | null;
  hashAlgorithms: string[];
  keyLength: number | null;
  keyType: string;
  notes: string | null;
  provider: string | null;
  publicKey: string | null;
  query: string;
  revoked: boolean;
  selector: string;
  serviceType: string | null;
  value: string;
};

export type SpfPosture = {
  a: string[];
  allPolicy: "allow_all" | "hardfail" | "missing" | "neutral" | "softfail";
  exists: string[];
  ip4: string[];
  ip6: string[];
  mx: string[];
  ptr: boolean;
  redirect: string | null;
};

export type MailSecurityReport = {
  bimi: string | null;
  dkim: DkimFinding[];
  dmarc: DmarcReport;
  mtaSts: string | null;
  openPgpKey: {
    status: "requires_mailbox";
    explanation: string;
  };
  tlsRpt: string | null;
  tlsa: DnsRecord[];
};

export type DnssecReport = {
  authenticatedData: boolean;
  dnskeyRecords: DnsRecord[];
  dsRecords: DnsRecord[];
  status: "insecure" | "signed" | "validated";
};

export type ReconRecords = {
  foundation: DnsQueryResult[];
  probedCnames: DnsQueryResult[];
  srv: DnsQueryResult[];
};

export type ReconCoverage = {
  completedStages: ReconStageId[];
  dkimSelectorsProbed: number;
  requestedStages: number;
  subdomainsProbed: number;
};

export type WebsiteScanReport = {
  bytesRead: number;
  contentType: string | null;
  embeddedResourceCount: number;
  error: string | null;
  finalUrl: string | null;
  inlineScriptCount: number;
  pageTitle: string | null;
  redirects: string[];
  requestedUrl: string;
  scannedAt: string;
  scriptSourceCount: number;
  status: "blocked" | "limited" | "scanned" | "unavailable";
  statusCode: number | null;
};

export type ReconResult = {
  checkedDomain: string;
  checkedAt: string;
  coverage: ReconCoverage;
  dnssec: DnssecReport;
  error: string | null;
  lookupCount: number;
  mailSecurity: MailSecurityReport;
  records: ReconRecords;
  schemaVersion: 2 | 3;
  spf: SpfResolution;
  spfPosture: SpfPosture;
  status: ReconStatus;
  technologies: DetectedTechnology[];
  warnings: string[];
  website?: WebsiteScanReport;
};

export const RECON_STAGE_IDS = [
  "foundation",
  "spf",
  "mail",
  "services-1",
  "services-2",
  "services-3",
  "services-4",
  "website",
] as const;

export type ReconStageId = (typeof RECON_STAGE_IDS)[number];

export type ReconStageResult = {
  dkim: DkimFinding[];
  domain: string;
  foundation: DnsQueryResult[];
  lookupCount: number;
  mailRecords: DnsQueryResult[];
  serviceRecords: DnsQueryResult[];
  spf: SpfResolution | null;
  stage: ReconStageId;
  technologies: DetectedTechnology[];
  warnings: string[];
  website: WebsiteScanReport | null;
};

export type ReconScanSession = {
  completedStages: ReconStageId[];
  domain: string;
  id: string;
  result: ReconResult | null;
  stageResults: Partial<Record<ReconStageId, ReconStageResult>>;
  startedAt: number;
  status: "complete" | "failed" | "running";
  updatedAt: number;
};
