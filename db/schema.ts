import { sql } from "drizzle-orm";
import {
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

export const domains = sqliteTable(
  "domains",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    spfRecord: text("spf_record"),
    status: text("status").notNull().default("unchecked"),
    addedAt: integer("added_at").notNull(),
    lastCheckedAt: integer("last_checked_at"),
    lastSuccessAt: integer("last_success_at"),
    lastError: text("last_error"),
    lookupCount: integer("lookup_count").notNull().default(0),
    toolCount: integer("tool_count").notNull().default(0),
    warningCount: integer("warning_count").notNull().default(0),
    latestResultJson: text("latest_result_json"),
  },
  (table) => [
    uniqueIndex("domains_name_unique").on(table.name),
    index("domains_last_checked_idx").on(table.lastCheckedAt),
  ],
);

export const tools = sqliteTable("tools", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  category: text("category").notNull(),
  description: text("description").notNull(),
  homepage: text("homepage"),
  hasLogin: integer("has_login", { mode: "boolean" }),
  severity: text("severity"),
});

export const domainTools = sqliteTable(
  "domain_tools",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    toolId: text("tool_id")
      .notNull()
      .references(() => tools.id, { onDelete: "cascade" }),
    evidenceJson: text("evidence_json").notNull().default("[]"),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    active: integer("active", { mode: "boolean" }).notNull().default(true),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.toolId] }),
    index("domain_tools_domain_active_idx").on(table.domainId, table.active),
  ],
);

export const reconScans = sqliteTable(
  "recon_scans",
  {
    id: text("id").primaryKey(),
    domain: text("domain").notNull(),
    status: text("status").notNull().default("running"),
    stageResultsJson: text("stage_results_json").notNull().default("{}"),
    resultJson: text("result_json"),
    userId: text("user_id"),
    apiKeyId: text("api_key_id"),
    requestedVia: text("requested_via").notNull().default("web"),
    startedAt: integer("started_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [index("recon_scans_updated_idx").on(table.updatedAt)],
);

export const reconScanStages = sqliteTable(
  "recon_scan_stages",
  {
    scanId: text("scan_id")
      .notNull()
      .references(() => reconScans.id, { onDelete: "cascade" }),
    stage: text("stage").notNull(),
    resultJson: text("result_json").notNull(),
    durationMs: integer("duration_ms").notNull().default(0),
    completedAt: integer("completed_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.scanId, table.stage] }),
    index("recon_scan_stages_scan_completed_idx").on(
      table.scanId,
      table.completedAt,
    ),
  ],
);

export const users = sqliteTable(
  "users",
  {
    id: text("id").primaryKey(),
    githubUserId: text("github_user_id").notNull(),
    githubLogin: text("github_login").notNull(),
    email: text("email"),
    name: text("name"),
    avatarUrl: text("avatar_url"),
    status: text("status").notNull().default("active"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
    lastLoginAt: integer("last_login_at").notNull(),
  },
  (table) => [
    uniqueIndex("users_github_user_id_unique").on(table.githubUserId),
    index("users_github_login_idx").on(table.githubLogin),
  ],
);

export const oauthLoginAttempts = sqliteTable(
  "oauth_login_attempts",
  {
    stateHash: text("state_hash").primaryKey(),
    codeVerifier: text("code_verifier").notNull(),
    redirectTo: text("redirect_to").notNull().default("/account"),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("oauth_login_attempts_expires_idx").on(table.expiresAt)],
);

export const userSessions = sqliteTable(
  "user_sessions",
  {
    tokenHash: text("token_hash").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    revokedAt: integer("revoked_at"),
    userAgent: text("user_agent"),
  },
  (table) => [
    index("user_sessions_user_expires_idx").on(table.userId, table.expiresAt),
  ],
);

export const apiKeys = sqliteTable(
  "api_keys",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    keyPrefix: text("key_prefix").notNull(),
    secretHash: text("secret_hash").notNull(),
    scopesJson: text("scopes_json").notNull().default("[]"),
    createdAt: integer("created_at").notNull(),
    expiresAt: integer("expires_at"),
    lastUsedAt: integer("last_used_at"),
    revokedAt: integer("revoked_at"),
  },
  (table) => [
    uniqueIndex("api_keys_prefix_unique").on(table.keyPrefix),
    index("api_keys_user_created_idx").on(table.userId, table.createdAt),
  ],
);

export const apiUsageDaily = sqliteTable(
  "api_usage_daily",
  {
    apiKeyId: text("api_key_id")
      .notNull()
      .references(() => apiKeys.id, { onDelete: "cascade" }),
    usageDate: text("usage_date").notNull(),
    requestCount: integer("request_count").notNull().default(0),
    scanCount: integer("scan_count").notNull().default(0),
    lastRequestAt: integer("last_request_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.apiKeyId, table.usageDate] }),
    index("api_usage_daily_date_idx").on(table.usageDate),
  ],
);

export const apiRateWindows = sqliteTable(
  "api_rate_windows",
  {
    apiKeyId: text("api_key_id")
      .notNull()
      .references(() => apiKeys.id, { onDelete: "cascade" }),
    windowStartedAt: integer("window_started_at").notNull(),
    requestCount: integer("request_count").notNull().default(0),
    scanCount: integer("scan_count").notNull().default(0),
  },
  (table) => [
    primaryKey({ columns: [table.apiKeyId, table.windowStartedAt] }),
    index("api_rate_windows_started_idx").on(table.windowStartedAt),
  ],
);

export const spiderUsageDaily = sqliteTable(
  "spider_usage_daily",
  {
    principalId: text("principal_id").notNull(),
    usageDate: text("usage_date").notNull(),
    requestCount: integer("request_count").notNull().default(0),
    creditsReserved: integer("credits_reserved").notNull().default(0),
    lastRequestAt: integer("last_request_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.principalId, table.usageDate] }),
    index("spider_usage_daily_date_idx").on(table.usageDate),
  ],
);

export const userDomains = sqliteTable(
  "user_domains",
  {
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    firstRequestedAt: integer("first_requested_at").notNull(),
    lastRequestedAt: integer("last_requested_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.userId, table.domainId] }),
    index("user_domains_domain_idx").on(table.domainId),
  ],
);

export const checks = sqliteTable(
  "checks",
  {
    id: text("id").primaryKey(),
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    checkedAt: integer("checked_at").notNull(),
    status: text("status").notNull(),
    rootRecord: text("root_record"),
    lookupCount: integer("lookup_count").notNull().default(0),
    durationMs: integer("duration_ms").notNull().default(0),
    error: text("error"),
    resultJson: text("result_json").notNull(),
    createdAt: text("created_at")
      .notNull()
      .default(sql`CURRENT_TIMESTAMP`),
  },
  (table) => [
    index("checks_domain_checked_idx").on(table.domainId, table.checkedAt),
  ],
);

export const ctSubdomains = sqliteTable(
  "ct_subdomains",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    subdomain: text("subdomain").notNull(),
    source: text("source").notNull(),
    addressesJson: text("addresses_json").notNull().default("[]"),
    cname: text("cname"),
    firstSeenInCt: text("first_seen_in_ct"),
    lastSeenInCt: text("last_seen_in_ct"),
    sensitive: integer("sensitive", { mode: "boolean" })
      .notNull()
      .default(false),
    lastCheckedAt: integer("last_checked_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.subdomain] }),
    index("ct_subdomains_domain_source_idx").on(table.domainId, table.source),
    index("ct_subdomains_subdomain_idx").on(table.subdomain),
  ],
);

export const domainAsns = sqliteTable(
  "domain_asns",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    asn: text("asn").notNull(),
    orgName: text("org_name").notNull(),
    prefix: text("prefix").notNull(),
    classification: text("classification").notNull(),
    sourceIp: text("source_ip").notNull(),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.asn, table.prefix] }),
    index("domain_asns_domain_idx").on(table.domainId),
    index("domain_asns_asn_idx").on(table.asn),
  ],
);

export const domainCertificates = sqliteTable(
  "domain_certificates",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    source: text("source").notNull(),
    subject: text("subject").notNull().default(""),
    issuer: text("issuer"),
    expiresAt: text("expires_at"),
    grade: text("grade"),
    sansJson: text("sans_json").notNull().default("[]"),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.source, table.subject] }),
    index("domain_certificates_domain_idx").on(table.domainId),
    index("domain_certificates_expiry_idx").on(table.expiresAt),
  ],
);

export const domainWhois = sqliteTable("domain_whois", {
  domainId: text("domain_id")
    .primaryKey()
    .references(() => domains.id, { onDelete: "cascade" }),
  organization: text("organization"),
  registrar: text("registrar"),
  createdAt: text("created_at"),
  expiresAt: text("expires_at"),
  updatedAt: text("updated_at"),
  nameServersJson: text("name_servers_json").notNull().default("[]"),
  lastCheckedAt: integer("last_checked_at").notNull(),
});

export const fingerprintObservations = sqliteTable(
  "fingerprint_observations",
  {
    id: text("id").primaryKey(),
    fingerprintType: text("fingerprint_type").notNull(),
    value: text("value").notNull(),
    sample: text("sample").notNull(),
    status: text("status").notNull().default("observed"),
    providerId: text("provider_id"),
    providerName: text("provider_name"),
    category: text("category"),
    description: text("description"),
    homepage: text("homepage"),
    approvedAt: integer("approved_at"),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    domainCount: integer("domain_count").notNull().default(1),
  },
  (table) => [
    uniqueIndex("fingerprint_observations_type_value_unique").on(
      table.fingerprintType,
      table.value,
    ),
    index("fingerprint_observations_status_domains_idx").on(
      table.status,
      table.domainCount,
    ),
  ],
);

export const domainFingerprintObservations = sqliteTable(
  "domain_fingerprint_observations",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    fingerprintId: text("fingerprint_id")
      .notNull()
      .references(() => fingerprintObservations.id, { onDelete: "cascade" }),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.fingerprintId] }),
    index("domain_fingerprint_domain_idx").on(table.domainId),
  ],
);

export const domainChanges = sqliteTable(
  "domain_changes",
  {
    id: text("id").primaryKey(),
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    changeType: text("change_type").notNull(),
    description: text("description").notNull(),
    detectedAt: integer("detected_at").notNull(),
    previousCheckId: text("previous_check_id"),
    currentCheckId: text("current_check_id").notNull(),
  },
  (table) => [
    index("domain_changes_domain_detected_idx").on(
      table.domainId,
      table.detectedAt,
    ),
  ],
);

export const passiveDns = sqliteTable(
  "passive_dns",
  {
    id: text("id").primaryKey(),
    hostname: text("hostname").notNull(),
    rootDomain: text("root_domain").notNull(),
    recordType: text("record_type").notNull(),
    value: text("value").notNull(),
    ttl: integer("ttl").notNull(),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
    source: text("source").notNull(),
  },
  (table) => [
    uniqueIndex("passive_dns_observation_unique").on(
      table.hostname,
      table.recordType,
      table.value,
      table.source,
    ),
    index("passive_dns_hostname_idx").on(table.hostname),
    index("passive_dns_value_idx").on(table.value),
    index("passive_dns_root_domain_idx").on(table.rootDomain),
  ],
);

export const analyticsIds = sqliteTable(
  "analytics_ids",
  {
    id: text("id").primaryKey(),
    analyticsId: text("analytics_id").notNull(),
    type: text("type").notNull(),
    domain: text("domain").notNull(),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
  },
  (table) => [
    uniqueIndex("analytics_ids_id_domain_unique").on(
      table.analyticsId,
      table.domain,
    ),
    index("analytics_ids_analytics_id_idx").on(table.analyticsId),
    index("analytics_ids_analytics_domain_idx").on(
      table.analyticsId,
      table.domain,
    ),
  ],
);

export const subdomainIndex = sqliteTable(
  "subdomain_index",
  {
    id: text("id").primaryKey(),
    subdomain: text("subdomain").notNull(),
    rootDomain: text("root_domain").notNull(),
    source: text("source").notNull(),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
  },
  (table) => [
    uniqueIndex("subdomain_index_observation_unique").on(
      table.subdomain,
      table.rootDomain,
      table.source,
    ),
    index("subdomain_index_root_domain_idx").on(table.rootDomain),
    index("subdomain_index_subdomain_idx").on(table.subdomain),
  ],
);

export const techDetections = sqliteTable(
  "tech_detections",
  {
    id: text("id").primaryKey(),
    technologyId: text("technology_id").notNull(),
    technologyName: text("technology_name").notNull(),
    domain: text("domain").notNull(),
    evidenceJson: text("evidence_json").notNull().default("[]"),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
    active: integer("active", { mode: "boolean" }).notNull().default(true),
    source: text("source").notNull(),
  },
  (table) => [
    uniqueIndex("tech_detections_technology_domain_unique").on(
      table.technologyId,
      table.domain,
    ),
    index("tech_detections_technology_idx").on(table.technologyId),
    index("tech_detections_domain_idx").on(table.domain),
  ],
);

export const urlCrawlSessions = sqliteTable(
  "url_crawl_sessions",
  {
    id: text("id").primaryKey(),
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    domain: text("domain").notNull(),
    userId: text("user_id"),
    apiKeyId: text("api_key_id"),
    status: text("status").notNull().default("running"),
    maxPages: integer("max_pages").notNull(),
    maxDepth: integer("max_depth").notNull(),
    pagesProcessed: integer("pages_processed").notNull().default(0),
    urlsDiscovered: integer("urls_discovered").notNull().default(0),
    sitemapDocumentsProcessed: integer("sitemap_documents_processed")
      .notNull()
      .default(0),
    blockedCount: integer("blocked_count").notNull().default(0),
    errorCount: integer("error_count").notNull().default(0),
    allowedHostsJson: text("allowed_hosts_json").notNull().default("[]"),
    robotsRulesJson: text("robots_rules_json").notNull().default("[]"),
    baselineJson: text("baseline_json"),
    limitReason: text("limit_reason"),
    error: text("error"),
    startedAt: integer("started_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
    completedAt: integer("completed_at"),
  },
  (table) => [
    index("url_crawl_sessions_domain_started_idx").on(
      table.domainId,
      table.startedAt,
    ),
    index("url_crawl_sessions_user_started_idx").on(
      table.userId,
      table.startedAt,
    ),
  ],
);

export const urlCrawlFrontier = sqliteTable(
  "url_crawl_frontier",
  {
    crawlId: text("crawl_id")
      .notNull()
      .references(() => urlCrawlSessions.id, { onDelete: "cascade" }),
    urlHash: text("url_hash").notNull(),
    url: text("url").notNull(),
    kind: text("kind").notNull(),
    depth: integer("depth").notNull(),
    priority: integer("priority").notNull(),
    status: text("status").notNull().default("queued"),
    discoverySourcesJson: text("discovery_sources_json").notNull().default("[]"),
    discoveredFrom: text("discovered_from"),
    createdAt: integer("created_at").notNull(),
    processedAt: integer("processed_at"),
    error: text("error"),
  },
  (table) => [
    primaryKey({ columns: [table.crawlId, table.urlHash] }),
    index("url_crawl_frontier_queue_idx").on(
      table.crawlId,
      table.status,
      table.priority,
      table.depth,
    ),
  ],
);

export const domainUrls = sqliteTable(
  "domain_urls",
  {
    domainId: text("domain_id")
      .notNull()
      .references(() => domains.id, { onDelete: "cascade" }),
    urlHash: text("url_hash").notNull(),
    url: text("url").notNull(),
    normalizedPath: text("normalized_path").notNull(),
    state: text("state").notNull(),
    statusCode: integer("status_code"),
    contentType: text("content_type"),
    title: text("title"),
    canonicalUrl: text("canonical_url"),
    redirectUrl: text("redirect_url"),
    discoverySourcesJson: text("discovery_sources_json").notNull().default("[]"),
    discoveredFrom: text("discovered_from"),
    crawlDepth: integer("crawl_depth").notNull().default(0),
    confidence: text("confidence").notNull().default("indicative"),
    historical: integer("historical", { mode: "boolean" })
      .notNull()
      .default(false),
    archiveFirstSeenAt: integer("archive_first_seen_at"),
    archiveLastSeenAt: integer("archive_last_seen_at"),
    firstSeenAt: integer("first_seen_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    lastCheckedAt: integer("last_checked_at"),
    lastCrawlId: text("last_crawl_id"),
  },
  (table) => [
    primaryKey({ columns: [table.domainId, table.urlHash] }),
    index("domain_urls_domain_state_idx").on(table.domainId, table.state),
    index("domain_urls_domain_path_idx").on(
      table.domainId,
      table.normalizedPath,
    ),
    index("domain_urls_last_checked_idx").on(table.lastCheckedAt),
  ],
);

export const ghuntEmailLookups = sqliteTable(
  "ghunt_email_lookups",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    status: text("status").notNull(),
    resultJson: text("result_json").notNull(),
    userId: text("user_id"),
    checkedAt: integer("checked_at").notNull(),
  },
  (table) => [
    index("ghunt_email_lookups_email_checked_idx").on(
      table.email,
      table.checkedAt,
    ),
    index("ghunt_email_lookups_user_checked_idx").on(
      table.userId,
      table.checkedAt,
    ),
  ],
);

export const ghuntEmailProfiles = sqliteTable(
  "ghunt_email_profiles",
  {
    email: text("email").primaryKey(),
    gaiaId: text("gaia_id"),
    profileJson: text("profile_json").notNull(),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
  },
  (table) => [
    index("ghunt_email_profiles_gaia_idx").on(table.gaiaId),
    index("ghunt_email_profiles_last_seen_idx").on(table.lastSeen),
  ],
);
