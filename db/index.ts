import { env } from "cloudflare:workers";
import { drizzle } from "drizzle-orm/d1";
import * as schema from "./schema";

let schemaReady: Promise<void> | null = null;

export function getD1(): D1Database {
  if (!env.DB) {
    throw new Error(
      "Cloudflare D1 binding `DB` is unavailable. The site must be started or deployed with its declared database binding.",
    );
  }

  return env.DB;
}

export function getDb() {
  return drizzle(getD1(), { schema });
}

export async function ensureSchema(): Promise<void> {
  if (!schemaReady) {
    schemaReady = initializeSchema().catch((error) => {
      schemaReady = null;
      throw error;
    });
  }
  return schemaReady;
}

async function initializeSchema(): Promise<void> {
  const d1 = getD1();
  await d1.batch([
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domains (
        id TEXT PRIMARY KEY NOT NULL,
        name TEXT NOT NULL UNIQUE,
        spf_record TEXT,
        status TEXT NOT NULL DEFAULT 'unchecked',
        added_at INTEGER NOT NULL,
        last_checked_at INTEGER,
        last_success_at INTEGER,
        last_error TEXT,
        lookup_count INTEGER NOT NULL DEFAULT 0,
        tool_count INTEGER NOT NULL DEFAULT 0,
        warning_count INTEGER NOT NULL DEFAULT 0,
        latest_result_json TEXT
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS tools (
        id TEXT PRIMARY KEY NOT NULL,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        description TEXT NOT NULL,
        homepage TEXT,
        has_login INTEGER,
        severity TEXT
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_tools (
        domain_id TEXT NOT NULL,
        tool_id TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '[]',
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (domain_id, tool_id),
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
        FOREIGN KEY (tool_id) REFERENCES tools(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS checks (
        id TEXT PRIMARY KEY NOT NULL,
        domain_id TEXT NOT NULL,
        checked_at INTEGER NOT NULL,
        status TEXT NOT NULL,
        root_record TEXT,
        lookup_count INTEGER NOT NULL DEFAULT 0,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        error TEXT,
        result_json TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS recon_scans (
        id TEXT PRIMARY KEY NOT NULL,
        domain TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'running',
        stage_results_json TEXT NOT NULL DEFAULT '{}',
        result_json TEXT,
        user_id TEXT,
        api_key_id TEXT,
        requested_via TEXT NOT NULL DEFAULT 'web',
        started_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS recon_scan_stages (
        scan_id TEXT NOT NULL,
        stage TEXT NOT NULL,
        result_json TEXT NOT NULL,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        completed_at INTEGER NOT NULL,
        PRIMARY KEY (scan_id, stage),
        FOREIGN KEY (scan_id) REFERENCES recon_scans(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY NOT NULL,
        github_user_id TEXT NOT NULL UNIQUE,
        github_login TEXT NOT NULL,
        email TEXT,
        name TEXT,
        avatar_url TEXT,
        status TEXT NOT NULL DEFAULT 'active',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        last_login_at INTEGER NOT NULL
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS oauth_login_attempts (
        state_hash TEXT PRIMARY KEY NOT NULL,
        code_verifier TEXT NOT NULL,
        redirect_to TEXT NOT NULL DEFAULT '/account',
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS user_sessions (
        token_hash TEXT PRIMARY KEY NOT NULL,
        user_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        revoked_at INTEGER,
        user_agent TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY NOT NULL,
        user_id TEXT NOT NULL,
        name TEXT NOT NULL,
        key_prefix TEXT NOT NULL UNIQUE,
        secret_hash TEXT NOT NULL,
        scopes_json TEXT NOT NULL DEFAULT '[]',
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        last_used_at INTEGER,
        revoked_at INTEGER,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS api_usage_daily (
        api_key_id TEXT NOT NULL,
        usage_date TEXT NOT NULL,
        request_count INTEGER NOT NULL DEFAULT 0,
        scan_count INTEGER NOT NULL DEFAULT 0,
        last_request_at INTEGER NOT NULL,
        PRIMARY KEY (api_key_id, usage_date),
        FOREIGN KEY (api_key_id) REFERENCES api_keys(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS api_rate_windows (
        api_key_id TEXT NOT NULL,
        window_started_at INTEGER NOT NULL,
        request_count INTEGER NOT NULL DEFAULT 0,
        scan_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (api_key_id, window_started_at),
        FOREIGN KEY (api_key_id) REFERENCES api_keys(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS spider_usage_daily (
        principal_id TEXT NOT NULL,
        usage_date TEXT NOT NULL,
        request_count INTEGER NOT NULL DEFAULT 0,
        credits_reserved INTEGER NOT NULL DEFAULT 0,
        last_request_at INTEGER NOT NULL,
        PRIMARY KEY (principal_id, usage_date)
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS user_domains (
        user_id TEXT NOT NULL,
        domain_id TEXT NOT NULL,
        first_requested_at INTEGER NOT NULL,
        last_requested_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, domain_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS ct_subdomains (
        domain_id TEXT NOT NULL,
        subdomain TEXT NOT NULL,
        source TEXT NOT NULL,
        addresses_json TEXT NOT NULL DEFAULT '[]',
        cname TEXT,
        first_seen_in_ct TEXT,
        last_seen_in_ct TEXT,
        sensitive INTEGER NOT NULL DEFAULT 0,
        last_checked_at INTEGER NOT NULL,
        PRIMARY KEY (domain_id, subdomain),
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_asns (
        domain_id TEXT NOT NULL,
        asn TEXT NOT NULL,
        org_name TEXT NOT NULL,
        prefix TEXT NOT NULL,
        classification TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        PRIMARY KEY (domain_id, asn, prefix),
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_certificates (
        domain_id TEXT NOT NULL,
        source TEXT NOT NULL,
        subject TEXT NOT NULL DEFAULT '',
        issuer TEXT,
        expires_at TEXT,
        grade TEXT,
        sans_json TEXT NOT NULL DEFAULT '[]',
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        PRIMARY KEY (domain_id, source, subject),
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_whois (
        domain_id TEXT PRIMARY KEY NOT NULL,
        organization TEXT,
        registrar TEXT,
        created_at TEXT,
        expires_at TEXT,
        updated_at TEXT,
        name_servers_json TEXT NOT NULL DEFAULT '[]',
        last_checked_at INTEGER NOT NULL,
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS fingerprint_observations (
        id TEXT PRIMARY KEY NOT NULL,
        fingerprint_type TEXT NOT NULL,
        value TEXT NOT NULL,
        sample TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'observed',
        provider_id TEXT,
        provider_name TEXT,
        category TEXT,
        description TEXT,
        homepage TEXT,
        approved_at INTEGER,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        domain_count INTEGER NOT NULL DEFAULT 1,
        UNIQUE (fingerprint_type, value)
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_fingerprint_observations (
        domain_id TEXT NOT NULL,
        fingerprint_id TEXT NOT NULL,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        PRIMARY KEY (domain_id, fingerprint_id),
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
        FOREIGN KEY (fingerprint_id) REFERENCES fingerprint_observations(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_changes (
        id TEXT PRIMARY KEY NOT NULL,
        domain_id TEXT NOT NULL,
        change_type TEXT NOT NULL,
        description TEXT NOT NULL,
        detected_at INTEGER NOT NULL,
        previous_check_id TEXT,
        current_check_id TEXT NOT NULL,
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS passive_dns (
        id TEXT PRIMARY KEY NOT NULL,
        hostname TEXT NOT NULL,
        root_domain TEXT NOT NULL,
        record_type TEXT NOT NULL,
        value TEXT NOT NULL,
        ttl INTEGER NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        source TEXT NOT NULL,
        UNIQUE (hostname, record_type, value, source)
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS analytics_ids (
        id TEXT PRIMARY KEY NOT NULL,
        analytics_id TEXT NOT NULL,
        type TEXT NOT NULL,
        domain TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        UNIQUE (analytics_id, domain)
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS subdomain_index (
        id TEXT PRIMARY KEY NOT NULL,
        subdomain TEXT NOT NULL,
        root_domain TEXT NOT NULL,
        source TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        UNIQUE (subdomain, root_domain, source)
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS tech_detections (
        id TEXT PRIMARY KEY NOT NULL,
        technology_id TEXT NOT NULL,
        technology_name TEXT NOT NULL,
        domain TEXT NOT NULL,
        evidence_json TEXT NOT NULL DEFAULT '[]',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        source TEXT NOT NULL,
        UNIQUE (technology_id, domain)
      )
    `),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domains_last_checked_idx ON domains(last_checked_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_tools_domain_active_idx ON domain_tools(domain_id, active)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS checks_domain_checked_idx ON checks(domain_id, checked_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS recon_scans_updated_idx ON recon_scans(updated_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS recon_scan_stages_scan_completed_idx ON recon_scan_stages(scan_id, completed_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS users_github_login_idx ON users(github_login)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS oauth_login_attempts_expires_idx ON oauth_login_attempts(expires_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS user_sessions_user_expires_idx ON user_sessions(user_id, expires_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS api_keys_user_created_idx ON api_keys(user_id, created_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS api_usage_daily_date_idx ON api_usage_daily(usage_date)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS api_rate_windows_started_idx ON api_rate_windows(window_started_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS spider_usage_daily_date_idx ON spider_usage_daily(usage_date)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS user_domains_domain_idx ON user_domains(domain_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS ct_subdomains_domain_source_idx ON ct_subdomains(domain_id, source)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS ct_subdomains_subdomain_idx ON ct_subdomains(subdomain)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_asns_domain_idx ON domain_asns(domain_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_asns_asn_idx ON domain_asns(asn)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_certificates_domain_idx ON domain_certificates(domain_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_certificates_expiry_idx ON domain_certificates(expires_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS fingerprint_observations_status_domains_idx ON fingerprint_observations(status, domain_count)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_fingerprint_domain_idx ON domain_fingerprint_observations(domain_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_changes_domain_detected_idx ON domain_changes(domain_id, detected_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS passive_dns_hostname_idx ON passive_dns(hostname)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS passive_dns_value_idx ON passive_dns(value)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS passive_dns_root_domain_idx ON passive_dns(root_domain)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS analytics_ids_analytics_id_idx ON analytics_ids(analytics_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS analytics_ids_analytics_domain_idx ON analytics_ids(analytics_id, domain)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS subdomain_index_root_domain_idx ON subdomain_index(root_domain)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS subdomain_index_subdomain_idx ON subdomain_index(subdomain)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS tech_detections_technology_idx ON tech_detections(technology_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS tech_detections_domain_idx ON tech_detections(domain)",
    ),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS url_crawl_sessions (
        id TEXT PRIMARY KEY NOT NULL,
        domain_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        user_id TEXT,
        api_key_id TEXT,
        status TEXT NOT NULL DEFAULT 'running',
        max_pages INTEGER NOT NULL,
        max_depth INTEGER NOT NULL,
        pages_processed INTEGER NOT NULL DEFAULT 0,
        urls_discovered INTEGER NOT NULL DEFAULT 0,
        sitemap_documents_processed INTEGER NOT NULL DEFAULT 0,
        blocked_count INTEGER NOT NULL DEFAULT 0,
        error_count INTEGER NOT NULL DEFAULT 0,
        allowed_hosts_json TEXT NOT NULL DEFAULT '[]',
        robots_rules_json TEXT NOT NULL DEFAULT '[]',
        baseline_json TEXT,
        limit_reason TEXT,
        error TEXT,
        started_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        completed_at INTEGER,
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS url_crawl_frontier (
        crawl_id TEXT NOT NULL,
        url_hash TEXT NOT NULL,
        url TEXT NOT NULL,
        kind TEXT NOT NULL,
        depth INTEGER NOT NULL,
        priority INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued',
        discovery_sources_json TEXT NOT NULL DEFAULT '[]',
        discovered_from TEXT,
        created_at INTEGER NOT NULL,
        processed_at INTEGER,
        error TEXT,
        PRIMARY KEY (crawl_id, url_hash),
        FOREIGN KEY (crawl_id) REFERENCES url_crawl_sessions(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS domain_urls (
        domain_id TEXT NOT NULL,
        url_hash TEXT NOT NULL,
        url TEXT NOT NULL,
        normalized_path TEXT NOT NULL,
        state TEXT NOT NULL,
        status_code INTEGER,
        content_type TEXT,
        title TEXT,
        canonical_url TEXT,
        redirect_url TEXT,
        discovery_sources_json TEXT NOT NULL DEFAULT '[]',
        discovered_from TEXT,
        crawl_depth INTEGER NOT NULL DEFAULT 0,
        confidence TEXT NOT NULL DEFAULT 'indicative',
        historical INTEGER NOT NULL DEFAULT 0,
        archive_first_seen_at INTEGER,
        archive_last_seen_at INTEGER,
        first_seen_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        last_checked_at INTEGER,
        last_crawl_id TEXT,
        PRIMARY KEY (domain_id, url_hash),
        FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
      )
    `),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS url_crawl_sessions_domain_started_idx ON url_crawl_sessions(domain_id, started_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS url_crawl_sessions_user_started_idx ON url_crawl_sessions(user_id, started_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS url_crawl_frontier_queue_idx ON url_crawl_frontier(crawl_id, status, priority, depth)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_urls_domain_state_idx ON domain_urls(domain_id, state)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_urls_domain_path_idx ON domain_urls(domain_id, normalized_path)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS domain_urls_last_checked_idx ON domain_urls(last_checked_at)",
    ),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS ghunt_email_lookups (
        id TEXT PRIMARY KEY NOT NULL,
        email TEXT NOT NULL,
        status TEXT NOT NULL,
        result_json TEXT NOT NULL,
        user_id TEXT,
        checked_at INTEGER NOT NULL
      )
    `),
    d1.prepare(`
      CREATE TABLE IF NOT EXISTS ghunt_email_profiles (
        email TEXT PRIMARY KEY NOT NULL,
        gaia_id TEXT,
        profile_json TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL
      )
    `),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS ghunt_email_lookups_email_checked_idx ON ghunt_email_lookups(email, checked_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS ghunt_email_lookups_user_checked_idx ON ghunt_email_lookups(user_id, checked_at)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS ghunt_email_profiles_gaia_idx ON ghunt_email_profiles(gaia_id)",
    ),
    d1.prepare(
      "CREATE INDEX IF NOT EXISTS ghunt_email_profiles_last_seen_idx ON ghunt_email_profiles(last_seen)",
    ),
  ]);

  const toolColumns = await d1
    .prepare("PRAGMA table_info(tools)")
    .all<{ name: string }>();
  if (!toolColumns.results.some((column) => column.name === "has_login")) {
    await d1.prepare("ALTER TABLE tools ADD COLUMN has_login INTEGER").run();
  }
  if (!toolColumns.results.some((column) => column.name === "severity")) {
    await d1.prepare("ALTER TABLE tools ADD COLUMN severity TEXT").run();
  }

  const fingerprintColumns = await d1
    .prepare("PRAGMA table_info(fingerprint_observations)")
    .all<{ name: string }>();
  const fingerprintAdditions = [
    ["provider_id", "TEXT"],
    ["provider_name", "TEXT"],
    ["category", "TEXT"],
    ["description", "TEXT"],
    ["homepage", "TEXT"],
    ["approved_at", "INTEGER"],
  ] as const;
  for (const [name, type] of fingerprintAdditions) {
    if (fingerprintColumns.results.some((column) => column.name === name)) {
      continue;
    }
    await d1
      .prepare(
        `ALTER TABLE fingerprint_observations ADD COLUMN ${name} ${type}`,
      )
      .run();
  }

  const reconScanColumns = await d1
    .prepare("PRAGMA table_info(recon_scans)")
    .all<{ name: string }>();
  const reconScanAdditions = [
    ["user_id", "TEXT"],
    ["api_key_id", "TEXT"],
    ["requested_via", "TEXT NOT NULL DEFAULT 'web'"],
  ] as const;
  for (const [name, type] of reconScanAdditions) {
    if (reconScanColumns.results.some((column) => column.name === name)) {
      continue;
    }
    await d1
      .prepare(`ALTER TABLE recon_scans ADD COLUMN ${name} ${type}`)
      .run();
  }

  const domainUrlColumns = await d1
    .prepare("PRAGMA table_info(domain_urls)")
    .all<{ name: string }>();
  const domainUrlAdditions = [
    ["archive_first_seen_at", "INTEGER"],
    ["archive_last_seen_at", "INTEGER"],
  ] as const;
  for (const [name, type] of domainUrlAdditions) {
    if (domainUrlColumns.results.some((column) => column.name === name)) continue;
    await d1.prepare(`ALTER TABLE domain_urls ADD COLUMN ${name} ${type}`).run();
  }

  // Older development builds retained full external redirect query strings.
  // Query values can contain transient OAuth state, so remove them before any
  // row is read. New URL crawls persist parameter names only.
  await d1
    .prepare(
      `
        UPDATE domain_urls
        SET redirect_url = substr(redirect_url, 1, instr(redirect_url, '?') - 1)
        WHERE
          redirect_url IS NOT NULL
          AND instr(redirect_url, '?') > 0
          AND instr(redirect_url, '={value}') = 0
      `,
    )
    .run();
}
