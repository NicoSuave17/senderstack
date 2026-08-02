import { ensureSchema, getD1 } from "@/db";
import { normalizeDomainScanInput } from "@/lib/domain";
import type { ReconResult } from "@/lib/recon/types";
import {
  inventoryUrlIdentity,
  normalizeInventoryUrl,
  normalizedPath,
  redactRedirectUrl,
} from "./discovery";
import {
  buildWaybackCdxUrl,
  commonCrawlCatalogUrl,
  normalizeArchiveResourceUrl,
} from "./archive";
import type {
  RobotsRule,
  Soft404Baseline,
  UrlConfidence,
  UrlCrawlCoverage,
  UrlCrawlSession,
  UrlCrawlStatus,
  UrlDiscoverySource,
  UrlFrontierKind,
  UrlInventoryRecord,
  UrlInventoryResponse,
  UrlInventoryState,
} from "./types";
import {
  URL_CRAWL_DEFAULT_MAX_DEPTH,
  URL_CRAWL_DEFAULT_MAX_PAGES,
  URL_CRAWL_MAX_PAGES,
} from "./types";

const STALE_CLAIM_MS = 90_000;
const MAX_RETURNED_RECORDS = 2_500;

type DomainRow = {
  id: string;
  latest_result_json: string | null;
  name: string;
};

export type UrlCrawlPrincipal = {
  allowAnyDomain?: boolean;
  apiKeyId: string | null;
  userId: string | null;
};

export type UrlCrawlSessionRow = {
  allowed_hosts_json: string;
  api_key_id: string | null;
  baseline_json: string | null;
  blocked_count: number;
  completed_at: number | null;
  domain: string;
  domain_id: string;
  error: string | null;
  error_count: number;
  id: string;
  limit_reason: string | null;
  max_depth: number;
  max_pages: number;
  pages_processed: number;
  robots_rules_json: string;
  sitemap_documents_processed: number;
  started_at: number;
  status: UrlCrawlStatus;
  updated_at: number;
  urls_discovered: number;
  user_id: string | null;
};

export type UrlFrontierRow = {
  crawl_id: string;
  depth: number;
  discovered_from: string | null;
  discovery_sources_json: string;
  error: string | null;
  kind: UrlFrontierKind;
  priority: number;
  status: "done" | "error" | "processing" | "queued";
  url: string;
  url_hash: string;
};

type DomainUrlRow = {
  archive_first_seen_at: number | null;
  archive_last_seen_at: number | null;
  canonical_url: string | null;
  confidence: UrlConfidence;
  content_type: string | null;
  crawl_depth: number;
  discovered_from: string | null;
  discovery_sources_json: string;
  first_seen_at: number;
  historical: number;
  last_checked_at: number | null;
  last_seen_at: number;
  normalized_path: string;
  redirect_url: string | null;
  state: UrlInventoryState;
  status_code: number | null;
  title: string | null;
  url: string;
};

type PreviousDomainUrlRow = Pick<
  DomainUrlRow,
  "crawl_depth" | "discovery_sources_json" | "historical" | "state" | "url"
>;

type ProcessedFrontierKindRow = {
  kind: UrlFrontierKind;
  processed: number;
};

type FrontierIdentityRow = Pick<UrlFrontierRow, "kind" | "url">;

type DiscoverySourceCountRow = {
  count: number;
  source: UrlDiscoverySource;
};

export type StoredUrlDiscovery = {
  archiveFirstSeenAt?: number | null;
  archiveLastSeenAt?: number | null;
  confidence: UrlConfidence;
  depth: number;
  discoveredFrom: string | null;
  historical?: boolean;
  inventory?: boolean;
  kind: UrlFrontierKind | "route-pattern";
  priority: number;
  queue?: boolean;
  source: UrlDiscoverySource;
  state?: UrlInventoryState;
  url: string;
};

export type VerifiedUrlUpdate = {
  canonicalUrl: string | null;
  confidence: UrlConfidence;
  contentType: string | null;
  depth: number;
  redirectUrl: string | null;
  state: UrlInventoryState;
  statusCode: number | null;
  title: string | null;
  url: string;
};

export async function startUrlCrawl(
  input: string,
  principal: UrlCrawlPrincipal,
  options: { maxDepth?: number; maxPages?: number } = {},
): Promise<UrlInventoryResponse> {
  await ensureSchema();
  const domain = normalizeDomainScanInput(input);
  const d1 = getD1();
  const domainRow = await d1
    .prepare("SELECT id, name, latest_result_json FROM domains WHERE name = ?1 LIMIT 1")
    .bind(domain)
    .first<DomainRow>();
  if (!domainRow) {
    throw new UrlInventoryAccessError(
      "Run the standard domain scan before building its URL inventory.",
      409,
    );
  }
  await assertDomainAccess(domainRow.id, principal);

  const existing = await d1
    .prepare(
      `
        SELECT * FROM url_crawl_sessions
        WHERE domain_id = ?1 AND status IN ('running', 'advancing')
        ORDER BY started_at DESC LIMIT 1
      `,
    )
    .bind(domainRow.id)
    .first<UrlCrawlSessionRow>();
  if (existing) {
    if (existing.status === "advancing" && existing.updated_at < Date.now() - STALE_CLAIM_MS) {
      await recoverStaleClaim(existing.id);
    }
    return readUrlInventory(existing.id, principal);
  }

  const maxPages = boundedInteger(
    options.maxPages,
    URL_CRAWL_DEFAULT_MAX_PAGES,
    25,
    URL_CRAWL_MAX_PAGES,
  );
  const maxDepth = boundedInteger(
    options.maxDepth,
    URL_CRAWL_DEFAULT_MAX_DEPTH,
    1,
    12,
  );
  const now = Date.now();
  const crawlId = crypto.randomUUID();
  const allowedHosts = websiteHosts(domain);
  await d1
    .prepare(
      `
        INSERT INTO url_crawl_sessions (
          id, domain_id, domain, user_id, api_key_id, status, max_pages,
          max_depth, allowed_hosts_json, started_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, 'running', ?6, ?7, ?8, ?9, ?9)
      `,
    )
    .bind(
      crawlId,
      domainRow.id,
      domain,
      principal.userId,
      principal.apiKeyId,
      maxPages,
      maxDepth,
      JSON.stringify(allowedHosts),
      now,
    )
    .run();

  const baseUrl = `https://${domain}/`;
  const baselineHash = (await sha256Hex(domain)).slice(0, 16);
  const internalSeeds: StoredUrlDiscovery[] = [
    {
      confidence: "confirmed",
      depth: 0,
      discoveredFrom: null,
      inventory: false,
      kind: "robots",
      priority: 0,
      queue: true,
      source: "homepage",
      url: `${baseUrl}robots.txt`,
    },
    {
      confidence: "confirmed",
      depth: 0,
      discoveredFrom: null,
      inventory: false,
      kind: "baseline",
      priority: 1,
      queue: true,
      source: "homepage",
      url: `${baseUrl}senderstack-not-found-${baselineHash}.html`,
    },
    ...[
      "sitemap.xml",
      "sitemap_index.xml",
      "sitemap-index.xml",
      "sitemap.xml.gz",
      "wp-sitemap.xml",
      "sitemap/sitemap.xml",
      "sitemaps/sitemap.xml",
      "news-sitemap.xml",
    ].map(
      (path, index): StoredUrlDiscovery => ({
        confidence: "indicative",
        depth: 0,
        discoveredFrom: `${baseUrl}robots.txt`,
        inventory: false,
        kind: "sitemap",
        priority: 2 + index,
        queue: true,
        source: "standard-sitemap",
        url: `${baseUrl}${path}`,
      }),
    ),
    {
      confidence: "confirmed",
      depth: 0,
      discoveredFrom: null,
      kind: "page",
      priority: 10,
      queue: true,
      source: "homepage",
      url: baseUrl,
    },
    ...["feed/", "rss.xml", "feed.xml", "atom.xml"].map(
      (path, index): StoredUrlDiscovery => ({
        confidence: "indicative",
        depth: 0,
        discoveredFrom: baseUrl,
        inventory: false,
        kind: "feed",
        priority: 30 + index,
        queue: true,
        source: "feed",
        url: `${baseUrl}${path}`,
      }),
    ),
    ...["manifest.json", "site.webmanifest", "manifest.webmanifest"].map(
      (path, index): StoredUrlDiscovery => ({
        confidence: "indicative",
        depth: 0,
        discoveredFrom: baseUrl,
        inventory: false,
        kind: "manifest",
        priority: 34 + index,
        queue: true,
        source: "web-app-manifest",
        url: `${baseUrl}${path}`,
      }),
    ),
    ...["service-worker.js", "sw.js"].map(
      (path, index): StoredUrlDiscovery => ({
        confidence: "indicative",
        depth: 0,
        discoveredFrom: baseUrl,
        inventory: false,
        kind: "javascript",
        priority: 37 + index,
        queue: true,
        source: "service-worker",
        url: `${baseUrl}${path}`,
      }),
    ),
    {
      confidence: "strong",
      depth: 0,
      discoveredFrom: null,
      inventory: false,
      kind: "archive",
      priority: 6,
      queue: true,
      source: "common-crawl",
      url: commonCrawlCatalogUrl(),
    },
  ];

  const prior = parseJson<ReconResult | null>(domainRow.latest_result_json, null);
  const priorWeb = prior?.publicIntelligence?.web;
  const priorHistorical = prior?.publicIntelligence?.historicalUrls ?? [];
  if (priorHistorical.length === 0) {
    internalSeeds.push({
      confidence: "strong",
      depth: 0,
      discoveredFrom: null,
      inventory: false,
      kind: "archive",
      priority: 6,
      queue: true,
      source: "wayback-cdx",
      url: buildWaybackCdxUrl(domain),
    });
  }
  const scanSeeds: StoredUrlDiscovery[] = [
    ...(priorWeb?.sitemapUrls ?? []).map(
      (url): StoredUrlDiscovery => ({
        confidence: "strong",
        depth: 1,
        discoveredFrom: `${baseUrl}sitemap.xml`,
        kind: "page",
        priority: 12,
        queue: true,
        source: "scan-sitemap",
        url,
      }),
    ),
    ...(priorWeb?.scannedPages ?? []).map(
      (url): StoredUrlDiscovery => ({
        confidence: "confirmed",
        depth: 1,
        discoveredFrom: baseUrl,
        kind: "page",
        priority: 11,
        queue: true,
        source: "scan-page",
        url,
      }),
    ),
    ...(priorWeb?.scriptSources ?? []).map(
      (url): StoredUrlDiscovery => ({
        confidence: "confirmed",
        depth: 1,
        discoveredFrom: baseUrl,
        inventory: false,
        kind: "javascript",
        priority: 8,
        queue: true,
        source: "javascript-bundle",
        url,
      }),
    ),
    ...apiSurfaceSeeds(priorWeb, baseUrl),
  ];
  const historical = priorHistorical.map(
    (item): StoredUrlDiscovery => ({
      archiveFirstSeenAt: parseIsoTimestamp(item.firstSeen),
      archiveLastSeenAt: parseIsoTimestamp(item.lastSeen),
      confidence: "indicative",
      depth: 0,
      discoveredFrom: null,
      historical: true,
      kind: "page",
      priority: 100,
      queue: true,
      source: "wayback-cdx",
      state: "historical-only",
      url: item.url,
    }),
  );
  const previousRows = await d1
    .prepare(
      `
        SELECT url, state, discovery_sources_json, historical, crawl_depth
        FROM domain_urls
        WHERE domain_id = ?1
        ORDER BY last_seen_at DESC
        LIMIT 1000
      `,
    )
    .bind(domainRow.id)
    .all<PreviousDomainUrlRow>();
  const previous = previousRows.results.map(
    (item): StoredUrlDiscovery => {
      const sources = parseJson<UrlDiscoverySource[]>(item.discovery_sources_json, []);
      const patternOnly = item.state === "route-pattern" || sources.includes("api-surface");
      return {
        confidence: "strong",
        depth: Math.min(item.crawl_depth, 1),
        discoveredFrom: null,
        historical: Boolean(item.historical),
        kind: patternOnly ? "route-pattern" : "page",
        priority: 14,
        queue: !patternOnly,
        source: "previous-crawl",
        state: patternOnly ? "route-pattern" : "discovered",
        url: item.url,
      };
    },
  );
  await saveDiscoveries(
    await getUrlCrawlSession(crawlId, principal),
    [...internalSeeds, ...scanSeeds, ...historical, ...previous],
  );
  await refreshDiscoveredCount(crawlId);
  return readUrlInventory(crawlId, principal);
}

export async function readLatestUrlInventory(
  input: string,
  principal: UrlCrawlPrincipal,
): Promise<UrlInventoryResponse> {
  await ensureSchema();
  const domain = normalizeDomainScanInput(input);
  const d1 = getD1();
  const domainRow = await d1
    .prepare("SELECT id, name, latest_result_json FROM domains WHERE name = ?1 LIMIT 1")
    .bind(domain)
    .first<DomainRow>();
  if (!domainRow) return { coverage: null, records: [], session: null };
  await assertDomainAccess(domainRow.id, principal);
  const row = await d1
    .prepare(
      "SELECT * FROM url_crawl_sessions WHERE domain_id = ?1 ORDER BY started_at DESC LIMIT 1",
    )
    .bind(domainRow.id)
    .first<UrlCrawlSessionRow>();
  return row
    ? readUrlInventory(row.id, principal)
    : { coverage: null, records: [], session: null };
}

export async function readUrlInventory(
  crawlId: string,
  principal: UrlCrawlPrincipal,
): Promise<UrlInventoryResponse> {
  const session = await getUrlCrawlSession(crawlId, principal);
  const d1 = getD1();
  const [recordsResult, frontier, processedKinds, sourceCounts] = await Promise.all([
    d1
      .prepare(
        `
          SELECT
            url, normalized_path, state, status_code, content_type, title,
            archive_first_seen_at, archive_last_seen_at,
            canonical_url, redirect_url, discovery_sources_json,
            discovered_from, crawl_depth, confidence, historical,
            first_seen_at, last_seen_at, last_checked_at
          FROM domain_urls
          WHERE domain_id = ?1
          ORDER BY
            CASE state
              WHEN 'live' THEN 0 WHEN 'redirect' THEN 1
              WHEN 'auth-required' THEN 2 WHEN 'blocked' THEN 3
              WHEN 'historical-only' THEN 4 WHEN 'discovered' THEN 5
              ELSE 6
            END,
            normalized_path ASC
          LIMIT ?2
        `,
      )
      .bind(session.domain_id, MAX_RETURNED_RECORDS)
      .all<DomainUrlRow>(),
    d1
      .prepare(
        "SELECT COUNT(*) AS count FROM url_crawl_frontier WHERE crawl_id = ?1 AND status IN ('queued', 'processing')",
      )
      .bind(crawlId)
      .first<{ count: number }>(),
    d1
      .prepare(
        `
          SELECT kind, COUNT(*) AS processed
          FROM url_crawl_frontier
          WHERE crawl_id = ?1 AND status IN ('done', 'error')
          GROUP BY kind
        `,
      )
      .bind(crawlId)
      .all<ProcessedFrontierKindRow>(),
    d1
      .prepare(
        `
          SELECT source.value AS source, COUNT(DISTINCT domain_urls.url_hash) AS count
          FROM domain_urls, json_each(domain_urls.discovery_sources_json) AS source
          WHERE domain_urls.domain_id = ?1
          GROUP BY source.value
        `,
      )
      .bind(session.domain_id)
      .all<DiscoverySourceCountRow>(),
  ]);
  const frontierRemaining = frontier?.count ?? 0;
  const records = recordsResult.results.map(toRecord);
  return {
    coverage: toCoverage(
      session,
      frontierRemaining,
      processedKinds.results,
      sourceCounts.results,
    ),
    records,
    session: toSession(session),
  };
}

export async function getUrlCrawlSession(
  crawlId: string,
  principal: UrlCrawlPrincipal,
): Promise<UrlCrawlSessionRow> {
  await ensureSchema();
  const row = await getD1()
    .prepare("SELECT * FROM url_crawl_sessions WHERE id = ?1 LIMIT 1")
    .bind(crawlId)
    .first<UrlCrawlSessionRow>();
  if (!row || (!principal.allowAnyDomain && row.user_id !== principal.userId)) {
    throw new UrlInventoryAccessError("This URL inventory does not exist.", 404);
  }
  return row;
}

export async function claimUrlCrawlBatch(
  crawlId: string,
  principal: UrlCrawlPrincipal,
  size: number,
): Promise<{ items: UrlFrontierRow[]; session: UrlCrawlSessionRow }> {
  let session = await getUrlCrawlSession(crawlId, principal);
  if (session.status === "complete" || session.status === "limit-reached" || session.status === "failed") {
    return { items: [], session };
  }
  if (session.status === "advancing" && session.updated_at < Date.now() - STALE_CLAIM_MS) {
    await recoverStaleClaim(crawlId);
    session = await getUrlCrawlSession(crawlId, principal);
  }
  const claimed = await getD1()
    .prepare(
      `
        UPDATE url_crawl_sessions
        SET status = 'advancing', updated_at = ?1
        WHERE id = ?2 AND status = 'running'
      `,
    )
    .bind(Date.now(), crawlId)
    .run();
  if (claimed.meta.changes !== 1) {
    throw new UrlInventoryAccessError(
      "This crawl is already processing another batch. Try again in a moment.",
      409,
    );
  }
  const result = await getD1()
    .prepare(
      `
        SELECT
          crawl_id, url_hash, url, kind, depth, priority, status,
          discovery_sources_json, discovered_from, error
        FROM url_crawl_frontier
        WHERE crawl_id = ?1 AND status = 'queued'
        ORDER BY priority ASC, depth ASC, created_at ASC
        LIMIT ?2
      `,
    )
    .bind(crawlId, size)
    .all<UrlFrontierRow>();
  if (result.results.length > 0) {
    await getD1().batch(
      result.results.map((item) =>
        getD1()
          .prepare(
            "UPDATE url_crawl_frontier SET status = 'processing', error = NULL WHERE crawl_id = ?1 AND url_hash = ?2 AND status = 'queued'",
          )
          .bind(crawlId, item.url_hash),
      ),
    );
  }
  return {
    items: result.results.map((item) => ({ ...item, status: "processing" })),
    session: { ...session, status: "advancing", updated_at: Date.now() },
  };
}

export async function saveDiscoveries(
  session: UrlCrawlSessionRow,
  discoveries: StoredUrlDiscovery[],
): Promise<number> {
  const allowedHosts = parseJson<string[]>(session.allowed_hosts_json, []);
  const unique = new Map<string, StoredUrlDiscovery>();
  for (const discovery of discoveries) {
    const normalized = discovery.kind === "archive"
      ? normalizeArchiveResourceUrl(discovery.url)
      : normalizeInventoryUrl(discovery.url, `https://${session.domain}/`, allowedHosts);
    if (!normalized) continue;
    const key = `${discovery.source}:${discovery.kind}:${inventoryUrlIdentity(normalized)}`;
    const previous = unique.get(key);
    if (previous) {
      if (discovery.priority < previous.priority) previous.priority = discovery.priority;
      continue;
    }
    unique.set(key, { ...discovery, url: normalized });
  }
  if (unique.size === 0) return 0;
  const now = Date.now();
  const [currentInventory, currentFrontier] = await Promise.all([
    getD1()
      .prepare("SELECT url FROM domain_urls WHERE domain_id = ?1 LIMIT 5000")
      .bind(session.domain_id)
      .all<{ url: string }>(),
    getD1()
      .prepare("SELECT url, kind FROM url_crawl_frontier WHERE crawl_id = ?1 LIMIT 5000")
      .bind(session.id)
      .all<FrontierIdentityRow>(),
  ]);
  const candidateCap = Math.min(5_000, session.max_pages * 5);
  const remainingInventory = Math.max(
    0,
    candidateCap - currentInventory.results.length,
  );
  const existingInventoryUrls = new Set(
    currentInventory.results.map((item) => inventoryUrlIdentity(item.url)),
  );
  let inventorySlotsUsed = 0;
  const acceptedInventoryUrls = new Set<string>();
  const frontierCap = Math.min(5_000, session.max_pages * 5);
  let remainingFrontier = Math.max(0, frontierCap - currentFrontier.results.length);
  const existingFrontierUrls = new Set(
    currentFrontier.results.map(
      (item) => `${item.kind}:${inventoryUrlIdentity(item.url)}`,
    ),
  );
  const acceptedFrontierUrls = new Set<string>();
  const accepted: StoredUrlDiscovery[] = [];
  for (const item of unique.values()) {
    if (item.inventory !== false) {
      const identity = inventoryUrlIdentity(item.url);
      if (!acceptedInventoryUrls.has(identity) && !existingInventoryUrls.has(identity)) {
        if (inventorySlotsUsed >= remainingInventory) continue;
        inventorySlotsUsed += 1;
        acceptedInventoryUrls.add(identity);
      }
    }
    let queue = item.queue;
    if (queue && item.kind !== "route-pattern") {
      const frontierIdentity = `${item.kind}:${inventoryUrlIdentity(item.url)}`;
      if (
        !acceptedFrontierUrls.has(frontierIdentity) &&
        !existingFrontierUrls.has(frontierIdentity)
      ) {
        if (remainingFrontier <= 0) queue = false;
        else {
          remainingFrontier -= 1;
          acceptedFrontierUrls.add(frontierIdentity);
        }
      }
    }
    accepted.push({ ...item, queue });
  }
  const prepared = await Promise.all(
    accepted.map(async (item) => ({
      ...item,
      urlHash: await sha256Hex(`${item.kind}:${inventoryUrlIdentity(item.url)}`),
      inventoryHash: await sha256Hex(inventoryUrlIdentity(item.url)),
    })),
  );
  const statements: D1PreparedStatement[] = [];
  for (const item of prepared) {
    const state = item.state ?? (item.kind === "route-pattern" ? "route-pattern" : "discovered");
    if (item.inventory !== false) {
      statements.push(
        getD1()
          .prepare(
            `
              INSERT INTO domain_urls (
                domain_id, url_hash, url, normalized_path, state,
                discovery_sources_json, discovered_from, crawl_depth,
                confidence, historical, first_seen_at, last_seen_at,
                last_checked_at, last_crawl_id, archive_first_seen_at,
                archive_last_seen_at
              ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11, NULL, ?12, ?13, ?14)
              ON CONFLICT(domain_id, url_hash) DO UPDATE SET
                state = CASE
                  WHEN excluded.state = 'discovered' AND domain_urls.state NOT IN ('historical-only', 'route-pattern')
                    THEN domain_urls.state
                  WHEN excluded.state = 'historical-only' AND domain_urls.state <> 'historical-only'
                    THEN domain_urls.state
                  ELSE excluded.state
                END,
                discovery_sources_json = (
                  SELECT json_group_array(value) FROM (
                    SELECT value FROM json_each(domain_urls.discovery_sources_json)
                    UNION SELECT value FROM json_each(excluded.discovery_sources_json)
                  )
                ),
                discovered_from = COALESCE(domain_urls.discovered_from, excluded.discovered_from),
                crawl_depth = MIN(domain_urls.crawl_depth, excluded.crawl_depth),
                confidence = CASE
                  WHEN domain_urls.confidence = 'confirmed' OR excluded.confidence = 'confirmed' THEN 'confirmed'
                  WHEN domain_urls.confidence = 'strong' OR excluded.confidence = 'strong' THEN 'strong'
                  ELSE 'indicative'
                END,
                historical = MAX(domain_urls.historical, excluded.historical),
                archive_first_seen_at = CASE
                  WHEN domain_urls.archive_first_seen_at IS NULL THEN excluded.archive_first_seen_at
                  WHEN excluded.archive_first_seen_at IS NULL THEN domain_urls.archive_first_seen_at
                  ELSE MIN(domain_urls.archive_first_seen_at, excluded.archive_first_seen_at)
                END,
                archive_last_seen_at = CASE
                  WHEN domain_urls.archive_last_seen_at IS NULL THEN excluded.archive_last_seen_at
                  WHEN excluded.archive_last_seen_at IS NULL THEN domain_urls.archive_last_seen_at
                  ELSE MAX(domain_urls.archive_last_seen_at, excluded.archive_last_seen_at)
                END,
                last_seen_at = excluded.last_seen_at,
                last_crawl_id = excluded.last_crawl_id
            `,
          )
          .bind(
            session.domain_id,
            item.inventoryHash,
            item.url,
            normalizedPath(item.url),
            state,
            JSON.stringify([item.source]),
            item.discoveredFrom,
            item.depth,
            item.confidence,
            item.historical ? 1 : 0,
            now,
            session.id,
            item.archiveFirstSeenAt ?? null,
            item.archiveLastSeenAt ?? null,
          ),
      );
    }
    if (item.queue && item.kind !== "route-pattern" && item.depth <= session.max_depth) {
      statements.push(
        getD1()
          .prepare(
            `
              INSERT INTO url_crawl_frontier (
                crawl_id, url_hash, url, kind, depth, priority, status,
                discovery_sources_json, discovered_from, created_at
              ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued', ?7, ?8, ?9)
              ON CONFLICT(crawl_id, url_hash) DO UPDATE SET
                discovery_sources_json = (
                  SELECT json_group_array(value) FROM (
                    SELECT value FROM json_each(url_crawl_frontier.discovery_sources_json)
                    UNION SELECT value FROM json_each(excluded.discovery_sources_json)
                  )
                ),
                priority = MIN(url_crawl_frontier.priority, excluded.priority),
                depth = MIN(url_crawl_frontier.depth, excluded.depth),
                discovered_from = COALESCE(url_crawl_frontier.discovered_from, excluded.discovered_from)
            `,
          )
          .bind(
            session.id,
            item.urlHash,
            item.url,
            item.kind,
            item.depth,
            item.priority,
            JSON.stringify([item.source]),
            item.discoveredFrom,
            now,
          ),
      );
    }
  }
  for (const batch of chunks(statements, 75)) await getD1().batch(batch);
  return inventorySlotsUsed;
}

export async function saveVerifiedUrl(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  update: VerifiedUrlUpdate,
): Promise<void> {
  const now = Date.now();
  const hash = await sha256Hex(inventoryUrlIdentity(update.url));
  await getD1()
    .prepare(
      `
        INSERT INTO domain_urls (
          domain_id, url_hash, url, normalized_path, state, status_code,
          content_type, title, canonical_url, redirect_url,
          discovery_sources_json, discovered_from, crawl_depth, confidence,
          historical, first_seen_at, last_seen_at, last_checked_at,
          last_crawl_id, archive_first_seen_at, archive_last_seen_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 0, ?15, ?15, ?15, ?16, NULL, NULL)
        ON CONFLICT(domain_id, url_hash) DO UPDATE SET
          state = excluded.state,
          status_code = excluded.status_code,
          content_type = excluded.content_type,
          title = excluded.title,
          canonical_url = excluded.canonical_url,
          redirect_url = excluded.redirect_url,
          discovery_sources_json = (
            SELECT json_group_array(value) FROM (
              SELECT value FROM json_each(domain_urls.discovery_sources_json)
              UNION SELECT value FROM json_each(excluded.discovery_sources_json)
            )
          ),
          discovered_from = COALESCE(domain_urls.discovered_from, excluded.discovered_from),
          crawl_depth = MIN(domain_urls.crawl_depth, excluded.crawl_depth),
          confidence = excluded.confidence,
          last_seen_at = excluded.last_seen_at,
          last_checked_at = excluded.last_checked_at,
          last_crawl_id = excluded.last_crawl_id
      `,
    )
    .bind(
      session.domain_id,
      hash,
      update.url,
      normalizedPath(update.url),
      update.state,
      update.statusCode,
      update.contentType,
      update.title,
      update.canonicalUrl,
      update.redirectUrl,
      item.discovery_sources_json,
      item.discovered_from,
      update.depth,
      update.confidence,
      now,
      session.id,
    )
    .run();
}

export async function completeFrontierItem(
  item: UrlFrontierRow,
  error: string | null,
): Promise<void> {
  await getD1()
    .prepare(
      "UPDATE url_crawl_frontier SET status = ?1, processed_at = ?2, error = ?3 WHERE crawl_id = ?4 AND url_hash = ?5",
    )
    .bind(error ? "error" : "done", Date.now(), error, item.crawl_id, item.url_hash)
    .run();
}

export async function requeueFrontierItem(item: UrlFrontierRow): Promise<void> {
  await getD1()
    .prepare(
      "UPDATE url_crawl_frontier SET status = 'queued', error = NULL WHERE crawl_id = ?1 AND url_hash = ?2 AND status = 'processing'",
    )
    .bind(item.crawl_id, item.url_hash)
    .run();
}

export async function setRobotsRules(
  crawlId: string,
  rules: RobotsRule[],
): Promise<void> {
  await getD1()
    .prepare("UPDATE url_crawl_sessions SET robots_rules_json = ?1, updated_at = ?2 WHERE id = ?3")
    .bind(JSON.stringify(rules), Date.now(), crawlId)
    .run();
}

export async function setSoft404Baseline(
  crawlId: string,
  baseline: Soft404Baseline,
): Promise<void> {
  await getD1()
    .prepare("UPDATE url_crawl_sessions SET baseline_json = ?1, updated_at = ?2 WHERE id = ?3")
    .bind(JSON.stringify(baseline), Date.now(), crawlId)
    .run();
}

export async function finishUrlCrawlBatch(
  crawlId: string,
  increments: {
    blocked: number;
    errors: number;
    pages: number;
    sitemaps: number;
  },
): Promise<void> {
  const d1 = getD1();
  const session = await d1
    .prepare("SELECT * FROM url_crawl_sessions WHERE id = ?1")
    .bind(crawlId)
    .first<UrlCrawlSessionRow>();
  if (!session) return;
  const queued = await d1
    .prepare("SELECT COUNT(*) AS count FROM url_crawl_frontier WHERE crawl_id = ?1 AND status = 'queued'")
    .bind(crawlId)
    .first<{ count: number }>();
  const pageTotal = session.pages_processed + increments.pages;
  const now = Date.now();
  const pageLimitReached = pageTotal >= session.max_pages && (queued?.count ?? 0) > 0;
  const done = (queued?.count ?? 0) === 0;
  const status: UrlCrawlStatus = pageLimitReached
    ? "limit-reached"
    : done
      ? "complete"
      : "running";
  const limitReason = pageLimitReached
    ? `The crawl reached its ${session.max_pages}-page verification limit with more candidates remaining.`
    : null;
  await d1
    .prepare(
      `
        UPDATE url_crawl_sessions SET
          status = ?1,
          pages_processed = pages_processed + ?2,
          sitemap_documents_processed = sitemap_documents_processed + ?3,
          blocked_count = blocked_count + ?4,
          error_count = error_count + ?5,
          urls_discovered = (
            SELECT COUNT(*) FROM domain_urls WHERE domain_id = url_crawl_sessions.domain_id
          ),
          limit_reason = ?6,
          error = NULL,
          updated_at = ?7,
          completed_at = CASE WHEN ?1 IN ('complete', 'limit-reached') THEN ?7 ELSE NULL END
        WHERE id = ?8
      `,
    )
    .bind(
      status,
      increments.pages,
      increments.sitemaps,
      increments.blocked,
      increments.errors,
      limitReason,
      now,
      crawlId,
    )
    .run();
}

export async function failUrlCrawlBatch(crawlId: string, error: unknown): Promise<void> {
  await getD1()
    .prepare(
      "UPDATE url_crawl_sessions SET status = 'running', error = ?1, error_count = error_count + 1, updated_at = ?2 WHERE id = ?3",
    )
    .bind(errorMessage(error), Date.now(), crawlId)
    .run();
  await getD1()
    .prepare(
      "UPDATE url_crawl_frontier SET status = 'queued' WHERE crawl_id = ?1 AND status = 'processing'",
    )
    .bind(crawlId)
    .run();
}

export class UrlInventoryAccessError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "UrlInventoryAccessError";
    this.status = status;
  }
}

export function parseSessionBaseline(session: UrlCrawlSessionRow): Soft404Baseline | null {
  return parseJson<Soft404Baseline | null>(session.baseline_json, null);
}

export function parseSessionRobots(session: UrlCrawlSessionRow): RobotsRule[] {
  return parseJson<RobotsRule[]>(session.robots_rules_json, []);
}

export function parseSessionHosts(session: UrlCrawlSessionRow): string[] {
  return parseJson<string[]>(session.allowed_hosts_json, []);
}

async function assertDomainAccess(
  domainId: string,
  principal: UrlCrawlPrincipal,
): Promise<void> {
  if (principal.allowAnyDomain) return;
  if (!principal.userId) {
    throw new UrlInventoryAccessError("Sign in to build this URL inventory.", 401);
  }
  const ownership = await getD1()
    .prepare("SELECT 1 AS found FROM user_domains WHERE user_id = ?1 AND domain_id = ?2")
    .bind(principal.userId, domainId)
    .first<{ found: number }>();
  if (!ownership) {
    throw new UrlInventoryAccessError("This saved domain does not exist.", 404);
  }
}

async function recoverStaleClaim(crawlId: string): Promise<void> {
  const d1 = getD1();
  await d1.batch([
    d1
      .prepare("UPDATE url_crawl_frontier SET status = 'queued' WHERE crawl_id = ?1 AND status = 'processing'")
      .bind(crawlId),
    d1
      .prepare("UPDATE url_crawl_sessions SET status = 'running', updated_at = ?1 WHERE id = ?2 AND status = 'advancing'")
      .bind(Date.now(), crawlId),
  ]);
}

async function refreshDiscoveredCount(crawlId: string): Promise<void> {
  await getD1()
    .prepare(
      `
        UPDATE url_crawl_sessions SET urls_discovered = (
          SELECT COUNT(*) FROM domain_urls WHERE domain_id = url_crawl_sessions.domain_id
        ) WHERE id = ?1
      `,
    )
    .bind(crawlId)
    .run();
}

function websiteHosts(domain: string): string[] {
  const counterpart = domain.startsWith("www.")
    ? domain.slice(4)
    : `www.${domain}`;
  return [...new Set([domain, counterpart])];
}

function boundedInteger(
  value: number | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new UrlInventoryAccessError(
      `Value must be a whole number from ${minimum} to ${maximum}.`,
      400,
    );
  }
  return value;
}

function toSession(row: UrlCrawlSessionRow): UrlCrawlSession {
  return {
    completedAt: toIso(row.completed_at),
    crawlId: row.id,
    domain: row.domain,
    error: row.error,
    startedAt: toIso(row.started_at) as string,
    status: row.status,
    updatedAt: toIso(row.updated_at) as string,
  };
}

function toCoverage(
  row: UrlCrawlSessionRow,
  frontierRemaining: number,
  processedKinds: ProcessedFrontierKindRow[],
  sourceCounts: DiscoverySourceCountRow[],
): UrlCrawlCoverage {
  const processed = new Map(
    processedKinds.map((item) => [item.kind, Number(item.processed) || 0]),
  );
  const discoverySourceCounts: Partial<Record<UrlDiscoverySource, number>> = {};
  for (const item of sourceCounts) {
    discoverySourceCounts[item.source] = Number(item.count) || 0;
  }
  return {
    archiveQueriesProcessed: processed.get("archive") ?? 0,
    blockedCount: row.blocked_count,
    discoverySourceCounts,
    errorCount: row.error_count,
    exhaustive: false,
    feedDocumentsProcessed: processed.get("feed") ?? 0,
    frontierRemaining,
    limitReason: row.limit_reason,
    maxDepth: row.max_depth,
    maxPages: row.max_pages,
    pagesProcessed: row.pages_processed,
    scriptDocumentsProcessed:
      (processed.get("javascript") ?? 0) + (processed.get("source-map") ?? 0),
    sitemapDocumentsProcessed: row.sitemap_documents_processed,
    structuredDocumentsProcessed: processed.get("manifest") ?? 0,
    sourceExhausted: row.status === "complete" && frontierRemaining === 0,
    urlsDiscovered: row.urls_discovered,
  };
}

function toRecord(row: DomainUrlRow): UrlInventoryRecord {
  const discoverySources = parseJson<UrlDiscoverySource[]>(row.discovery_sources_json, []);
  return {
    archiveFirstSeenAt: toIso(row.archive_first_seen_at),
    archiveLastSeenAt: toIso(row.archive_last_seen_at),
    canonicalUrl: row.canonical_url,
    confidence: row.confidence,
    contentType: row.content_type,
    crawlDepth: row.crawl_depth,
    discoverySources,
    discoveredFrom: row.discovered_from,
    firstSeenAt: toIso(row.first_seen_at) as string,
    historical: Boolean(row.historical),
    lastCheckedAt: toIso(row.last_checked_at),
    lastSeenAt: toIso(row.last_seen_at) as string,
    normalizedPath: row.normalized_path,
    redirectUrl: row.redirect_url ? redactRedirectUrl(row.redirect_url) : null,
    resourceType: discoverySources.includes("api-surface")
      ? "api-endpoint"
      : row.state === "route-pattern"
        ? "route-pattern"
        : "page",
    state: row.state,
    statusCode: row.status_code,
    title: row.title,
    url: row.url,
  };
}

function apiSurfaceSeeds(
  web: ReconResult["publicIntelligence"]["web"] | undefined,
  baseUrl: string,
): StoredUrlDiscovery[] {
  if (!web) return [];
  const templates = new Set<string>([
    ...(web.apiSurface ?? [])
      .filter((endpoint) => endpoint.firstParty && endpoint.protocol === "http")
      .map((endpoint) => endpoint.urlTemplate),
    ...web.apiEndpoints,
    ...(web.networkRequests ?? [])
      .filter((request) => request.firstParty)
      .map((request) => request.urlTemplate),
  ]);
  return [...templates].map((url): StoredUrlDiscovery => ({
    confidence: "strong",
    depth: 0,
    discoveredFrom: baseUrl,
    kind: "route-pattern",
    priority: 70,
    queue: false,
    source: "api-surface",
    state: "route-pattern",
    url,
  }));
}

function parseIsoTimestamp(value: string | null): number | null {
  if (!value) return null;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : null;
}

function chunks<T>(values: T[], size: number): T[][] {
  const result: T[][] = [];
  for (let index = 0; index < values.length; index += size) {
    result.push(values.slice(index, index + size));
  }
  return result;
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function parseJson<T>(value: string | null, fallback: T): T {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function toIso(timestamp: number | null): string | null {
  return timestamp === null ? null : new Date(timestamp).toISOString();
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "The crawl batch failed.";
}
