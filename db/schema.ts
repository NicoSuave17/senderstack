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

export const emailLookups = sqliteTable(
  "email_lookups",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    emailDomain: text("email_domain").notNull(),
    providerType: text("provider_type").notNull(),
    status: text("status").notNull().default("running"),
    resultJson: text("result_json"),
    startedAt: integer("started_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
    completedAt: integer("completed_at"),
    userId: text("user_id"),
    apiKeyId: text("api_key_id"),
    requestedVia: text("requested_via").notNull().default("web"),
  },
  (table) => [
    index("email_lookups_email_updated_idx").on(table.email, table.updatedAt),
    index("email_lookups_updated_idx").on(table.updatedAt),
  ],
);

export const emailLookupStages = sqliteTable(
  "email_lookup_stages",
  {
    emailLookupId: text("email_lookup_id")
      .notNull()
      .references(() => emailLookups.id, { onDelete: "cascade" }),
    stage: text("stage").notNull(),
    resultJson: text("result_json").notNull(),
    durationMs: integer("duration_ms").notNull().default(0),
    completedAt: integer("completed_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.emailLookupId, table.stage] }),
    index("email_lookup_stages_lookup_completed_idx").on(
      table.emailLookupId,
      table.completedAt,
    ),
  ],
);

export const emailBreachRecords = sqliteTable(
  "email_breach_records",
  {
    id: text("id").primaryKey(),
    emailLookupId: text("email_lookup_id")
      .notNull()
      .references(() => emailLookups.id, { onDelete: "cascade" }),
    breachName: text("breach_name").notNull(),
    breachDate: text("breach_date"),
    dataClassesJson: text("data_classes_json").notNull().default("[]"),
    source: text("source").notNull(),
    description: text("description"),
    verified: integer("verified", { mode: "boolean" }).notNull().default(false),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
  },
  (table) => [
    uniqueIndex("email_breach_unique").on(
      table.emailLookupId,
      table.breachName,
      table.source,
    ),
    index("email_breach_lookup_idx").on(table.emailLookupId),
  ],
);

export const emailAccountEnum = sqliteTable(
  "email_account_enum",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    serviceName: text("service_name").notNull(),
    serviceDomain: text("service_domain").notNull(),
    exists: integer("account_exists", { mode: "boolean" }).notNull(),
    detectionMethod: text("detection_method").notNull(),
    evidenceJson: text("evidence_json").notNull(),
    partiallyObfuscatedRecoveryEmail: text("recovery_email"),
    partiallyObfuscatedRecoveryPhone: text("recovery_phone"),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
    ttlExpires: integer("ttl_expires").notNull(),
  },
  (table) => [
    uniqueIndex("email_account_enum_unique").on(
      table.email,
      table.serviceDomain,
    ),
    index("email_account_enum_email_idx").on(table.email),
    index("email_account_enum_ttl_idx").on(table.ttlExpires),
  ],
);

export const emailGoogleProfiles = sqliteTable(
  "email_google_profiles",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    gaiaId: text("gaia_id"),
    displayName: text("display_name"),
    profilePhotoUrl: text("profile_photo_url"),
    accountType: text("account_type").notNull(),
    workspaceDomain: text("workspace_domain"),
    servicesActivatedJson: text("services_json").notNull().default("[]"),
    youtubeChannelUrl: text("youtube_channel_url"),
    mapsReviewsPublic: integer("maps_reviews_public", { mode: "boolean" }),
    mapsReviewsCount: integer("maps_reviews_count"),
    calendarPublic: integer("calendar_public", { mode: "boolean" }),
    calendarExposureLevel: text("calendar_exposure_level"),
    lastProfileEdit: text("last_profile_edit"),
    otherUsernamesJson: text("other_usernames_json").notNull().default("[]"),
    firstSeen: integer("first_seen").notNull(),
    lastSeen: integer("last_seen").notNull(),
    ttlExpires: integer("ttl_expires").notNull(),
  },
  (table) => [
    uniqueIndex("email_google_profiles_email_unique").on(table.email),
    index("email_google_profiles_gaia_idx").on(table.gaiaId),
    index("email_google_profiles_ttl_idx").on(table.ttlExpires),
  ],
);
