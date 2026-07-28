import type { SpfResolution } from "@/lib/spf/resolver";

export type ReconStatus = "error" | "healthy" | "warning";

export type Confidence = "confirmed" | "strong" | "indicative";

export type Severity = "critical" | "high" | "informational" | "low" | "medium";

export type TechnologyCategory =
  | "A/B testing"
  | "Advertising"
  | "Analytics"
  | "Authentication"
  | "B2B identity & visitor tracking"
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

export const TECHNOLOGY_CATEGORIES = [
  "A/B testing",
  "Advertising",
  "Analytics",
  "B2B identity & visitor tracking",
  "Authentication",
  "Blog",
  "CDN",
  "Certificate authority",
  "CMS",
  "Cloud & infrastructure",
  "Collaboration",
  "Communications",
  "Community",
  "CRM & marketing",
  "Design",
  "Documentation",
  "Ecommerce",
  "Education",
  "Email delivery",
  "Email hosting",
  "Email security",
  "Error tracking",
  "eSignature",
  "File storage",
  "Forms",
  "Helpdesk",
  "Hosting",
  "HR & recruiting",
  "Monitoring",
  "Payments",
  "Personalization",
  "Productivity suite",
  "Push notifications",
  "Realtime",
  "Reviews",
  "Scheduling",
  "Search",
  "Search & webmaster",
  "Security",
  "Social media",
  "Status page",
  "Subscriptions",
  "Video",
  "Web framework",
] as const satisfies readonly TechnologyCategory[];

export type TechnologyEvidence = {
  confidence: Confidence;
  details?: Record<string, string>;
  match: string;
  meaning: string;
  query: string;
  recordType:
    | "A"
    | "AAAA"
    | "CAA"
    | "CNAME"
    | "MX"
    | "NSEC"
    | "NSEC3"
    | "NS"
    | "SRV"
    | "TXT"
    | "HTML"
    | "HTTP"
    | "API"
    | "FILE"
    | "RDAP"
    | "TLS";
  signal:
    | "api-discovery"
    | "analytics-id"
    | "asn"
    | "axfr"
    | "caa"
    | "cname"
    | "cookie"
    | "ct"
    | "cve"
    | "dkim"
    | "dns-brute"
    | "dns-feature"
    | "embedded-resource"
    | "error-page"
    | "favicon-hash"
    | "header"
    | "identity-tool"
    | "inline-script"
    | "ip"
    | "ipv6"
    | "js-bundle"
    | "json-ld"
    | "markup"
    | "metadata"
    | "mx"
    | "naming-convention"
    | "nsec"
    | "ns"
    | "package-registry"
    | "passive-dns"
    | "path-probe"
    | "robots"
    | "script-src"
    | "sitemap"
    | "source-map"
    | "spf"
    | "srv"
    | "tls"
    | "tls-config"
    | "ttl"
    | "txt"
    | "waf"
    | "wayback"
    | "well-known"
    | "whois"
    | "wildcard";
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
  severity?: Severity;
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
  | "NSEC"
  | "NSEC3"
  | "NS"
  | "PTR"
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
  authorityRecords: DnsRecord[];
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
  ctSubdomainsDiscovered: number;
  dkimSelectorsProbed: number;
  dnsBruteLabelsAttempted: number;
  pathsProbed: number;
  publicSourcesQueried: number;
  requestedStages: number;
  subdomainsProbed: number;
  unknownFingerprintsCaptured: number;
};

export type DiscoveredHost = {
  addresses: string[];
  cname: string | null;
  firstSeen: string | null;
  hostname: string;
  lastSeen: string | null;
  sensitive: boolean;
  source: "ct" | "dns-brute" | "nsec" | "service" | "tls";
};

export type AsnRecord = {
  asn: string;
  classification: "cloud" | "company" | "shared" | "unknown";
  orgName: string;
  prefix: string;
  sourceIp: string;
};

export type CertificateRecord = {
  expiresAt: string | null;
  grade: string | null;
  issuer: string | null;
  sans: string[];
  source: "ct" | "https" | "ssllabs-cache";
  subject: string | null;
};

export type PathProbeRecord = {
  contentType: string | null;
  path: string;
  statusCode: number;
};

export type JavaScriptAnalysisSummary = {
  attemptedScriptCount: number;
  bytesInspected: number;
  discoveredImportCount: number;
  entryScriptCount: number;
  fetchedScriptCount: number;
  maxDepthReached: number;
  resourceLimit: number;
  scannedUrls: string[];
  sourceMapCount: number;
  truncated: boolean;
};

export type ApiDiscoverySourceType =
  | "html-form"
  | "html-source"
  | "inline-script"
  | "javascript"
  | "network"
  | "openapi"
  | "source-map";

export type ApiPayloadField = {
  location: "body" | "header" | "path" | "query" | "response";
  name: string;
  required: boolean | null;
  type: string;
};

export type ApiEndpointSource = {
  detail: string;
  lineNumber: number | null;
  sourceType: ApiDiscoverySourceType;
  sourceUrl: string;
};

export type ApiEndpointEvidence = {
  authHints: string[];
  confidence: Confidence;
  firstParty: boolean;
  firstSeenAt: string;
  host: string | null;
  lastSeenAt: string;
  method: string | null;
  protocol: "graphql" | "http" | "sse" | "websocket";
  request: {
    contentTypes: string[];
    fields: ApiPayloadField[];
    headerNames: string[];
    queryParameters: string[];
  };
  response: {
    contentTypes: string[];
    fields: ApiPayloadField[];
    statusCodes: string[];
  };
  sensitiveValuesRedacted: true;
  sources: ApiEndpointSource[];
  urlTemplate: string;
};

export type ApiSchemaAnalysisSummary = {
  attemptedDocumentCount: number;
  discoveredDocumentCount: number;
  documentUrls: string[];
  endpointCount: number;
  parsedDocumentCount: number;
  truncated: boolean;
};

export type WebNetworkRequestEvidence = {
  contentType: string | null;
  firstParty: boolean;
  firstSeenAt: string;
  headerNames: string[];
  host: string;
  lastSeenAt: string;
  method: string;
  path: string;
  queryParameters: string[];
  requestBodyFields: string[];
  resourceType: string | null;
  sensitiveValuesRedacted: true;
  statusCode: number | null;
  urlTemplate: string;
};

export type SpiderRetrievalSummary = {
  attempted: boolean;
  cacheMaxAgeHours: 24;
  checkedAt: string;
  creditCap: 100;
  creditsUsed: number | null;
  error: string | null;
  networkRequestCount: number;
  outcome:
    | "disabled"
    | "failed"
    | "not-needed"
    | "quota-exceeded"
    | "recovered"
    | "unconfigured";
  source: "spider-unblocker";
};

export type WebRetrievalCoverage = {
  challengeProvider: string | null;
  challengeReason: string | null;
  coverage: "blocked" | "direct" | "spider-rendered" | "unavailable";
  directStatusCode: number | null;
  spider: SpiderRetrievalSummary;
};

export type PublicWebProfile = {
  analyticsIds: string[];
  apiEndpoints: string[];
  apiSchemaAnalysis?: ApiSchemaAnalysisSummary | null;
  apiSchemaUrls?: string[];
  apiSurface?: ApiEndpointEvidence[];
  cookieNames: string[];
  faviconHash: number | null;
  headers: Record<string, string>;
  hreflangs: string[];
  metadata: Record<string, string>;
  networkRequests?: WebNetworkRequestEvidence[];
  paths: PathProbeRecord[];
  robotsPaths: string[];
  scannedPages?: string[];
  scriptSources: string[];
  sitemapUrls: string[];
  jsAnalysis?: JavaScriptAnalysisSummary | null;
  retrieval?: WebRetrievalCoverage | null;
};

export type PassiveDnsHistoryRecord = {
  currentlyPresent: boolean | null;
  firstSeen: string;
  hostname: string;
  lastSeen: string;
  recordType: DnsRecordType;
  sources: string[];
  ttl: number;
  value: string;
};

export type SubdomainHistoryRecord = {
  currentlyPresent: boolean | null;
  firstSeen: string;
  hostname: string;
  lastSeen: string;
  rootDomain: string;
  sources: string[];
};

export type RelatedDomainCorrelation = {
  analyticsId: string;
  analyticsType: string;
  confidence: "indicative";
  domain: string;
  explanation: string;
  firstSeen: string;
  lastSeen: string;
};

export type TechnologyHistoryRecord = {
  active: boolean;
  evidence: TechnologyEvidence[];
  firstSeen: string;
  lastSeen: string;
  source: string;
  technologyId: string;
  technologyName: string;
};

export type DomainChangeHistoryRecord = {
  changeType: DomainChange["changeType"];
  currentCheckId: string;
  description: string;
  detectedAt: string;
  previousCheckId: string | null;
};

export type WhoisRecord = {
  createdAt: string | null;
  expiresAt: string | null;
  nameServers: string[];
  organization: string | null;
  registrar: string | null;
  updatedAt: string | null;
};

export type HistoricalUrl = {
  firstSeen: string | null;
  lastSeen: string | null;
  statusCode: number | null;
  url: string;
};

export type PackageRecord = {
  ecosystem: "docker" | "maven" | "npm" | "pypi" | "rubygems";
  name: string;
  sourceUrl: string;
};

export type VulnerabilityRecord = {
  cveId: string;
  cvssScore: number | null;
  description: string;
  matchedTechnology: string;
};

export type UnknownFingerprint = {
  fingerprintType:
    | "cname-suffix"
    | "cookie-name"
    | "header"
    | "mx-suffix"
    | "ns-suffix"
    | "script-host"
    | "txt-prefix";
  sample: string;
  value: string;
};

export type PublicIntelligence = {
  asns: AsnRecord[];
  certificates: CertificateRecord[];
  changeHistory?: DomainChangeHistoryRecord[];
  historicalUrls: HistoricalUrl[];
  passiveDns?: PassiveDnsHistoryRecord[];
  packages: PackageRecord[];
  relatedDomains?: RelatedDomainCorrelation[];
  subdomains: DiscoveredHost[];
  subdomainHistory?: SubdomainHistoryRecord[];
  technologyHistory?: TechnologyHistoryRecord[];
  unknownFingerprints: UnknownFingerprint[];
  vulnerabilities: VulnerabilityRecord[];
  web: PublicWebProfile;
  whois: WhoisRecord | null;
};

export type Grade = "A" | "B" | "C" | "D" | "F";

export type SecurityPosture = {
  dnsSecurity: { findings: string[]; grade: Grade };
  emailSecurity: { findings: string[]; grade: Grade };
  infrastructureExposure: { findings: string[]; grade: Grade };
  overall: { grade: Grade; score: number };
  tlsSecurity: { findings: string[]; grade: Grade };
  webSecurity: { findings: string[]; grade: Grade };
};

export type BusinessProfile = {
  businessModel: string[];
  companyStage: string;
  customerType: string;
  hiringStatus: string;
  keyVendors: string[];
  targetMarkets: string[];
  techSophistication: string;
};

export type MaturityAssessment = {
  devopsMaturity: "advanced" | "basic" | "standard" | "unknown";
  dnsMaturity: "legacy" | "modern" | "standard";
  emailMaturity: "basic" | "enterprise" | "legacy" | "standard";
  hostingMaturity: "cloud" | "cloud-native" | "legacy" | "traditional";
  overallMaturity:
    "enterprise" | "growth" | "legacy" | "small-business" | "startup";
  securityMaturity: "basic" | "developing" | "mature" | "none";
  signals: string[];
};

export type DomainChange = {
  after?: string | null;
  before?: string | null;
  changeType: "coverage" | "dns" | "posture" | "subdomain" | "technology";
  confidence?: Confidence;
  description: string;
  entityId?: string;
  entityName?: string;
  observedAt?: string;
  state?:
    | "appeared"
    | "changed"
    | "comparison_withheld"
    | "no_longer_observed";
};

export type WebsiteScanReport = {
  bytesRead: number;
  contentType: string | null;
  challengeProvider?: string | null;
  challengeReason?: string | null;
  embeddedResourceCount: number;
  error: string | null;
  finalUrl: string | null;
  inlineScriptCount: number;
  pageTitle: string | null;
  redirects: string[];
  requestedUrl: string;
  scannedAt: string;
  scriptSourceCount: number;
  source?: "direct" | "spider-rendered";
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
  businessProfile: BusinessProfile;
  changes: DomainChange[];
  maturityAssessment: MaturityAssessment;
  publicIntelligence: PublicIntelligence;
  records: ReconRecords;
  schemaVersion: 2 | 3 | 4 | 5 | 6 | 7;
  securityPosture: SecurityPosture;
  spf: SpfResolution;
  spfPosture: SpfPosture;
  status: ReconStatus;
  technologies: DetectedTechnology[];
  warnings: string[];
  website?: WebsiteScanReport;
};

export const DNS_BRUTE_STAGE_IDS = [
  "dns-brute-01",
  "dns-brute-02",
  "dns-brute-03",
  "dns-brute-04",
  "dns-brute-05",
  "dns-brute-06",
  "dns-brute-07",
  "dns-brute-08",
  "dns-brute-09",
  "dns-brute-10",
  "dns-brute-11",
  "dns-brute-12",
  "dns-brute-13",
  "dns-brute-14",
  "dns-brute-15",
  "dns-brute-16",
  "dns-brute-17",
  "dns-brute-18",
  "dns-brute-19",
  "dns-brute-20",
  "dns-brute-21",
  "dns-brute-22",
] as const;

export const RECON_STAGE_IDS = [
  "foundation",
  "spf",
  "mail",
  "services-1",
  "services-2",
  "services-3",
  "services-4",
  "website",
  "spider-render",
  "ct",
  ...DNS_BRUTE_STAGE_IDS,
  "asn",
  "tls",
  "web-deep",
  "paths-1",
  "paths-2",
  "js-analysis",
  "api-schema",
  "wayback",
  "packages",
  "whois",
  "cve",
  "learning",
  "passive-dns",
] as const;

export type ReconStageId = (typeof RECON_STAGE_IDS)[number];

export type ReconStageResult = {
  dnsObservations?: DnsQueryResult[];
  intelligence?: Partial<PublicIntelligence>;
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
  apiKeyId?: string | null;
  completedStages: ReconStageId[];
  domain: string;
  id: string;
  requestedVia?: "api" | "web";
  result: ReconResult | null;
  stageResults: Partial<Record<ReconStageId, ReconStageResult>>;
  startedAt: number;
  status: "complete" | "failed" | "finalizing" | "running";
  updatedAt: number;
  userId?: string | null;
};
