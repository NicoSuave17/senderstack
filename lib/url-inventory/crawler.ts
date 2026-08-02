import { DnsClient, mapWithConcurrency } from "@/lib/recon/dns";
import { detectWebChallenge } from "@/lib/web/challenge";
import {
  discoverApiSurfaceFromHtml,
  discoverApiSurfaceFromJavaScript,
  discoverApiSurfaceFromSourceMap,
} from "@/lib/recon/api-discovery";
import type { ApiEndpointEvidence } from "@/lib/recon/types";
import {
  decodeBody,
  safeFetchPublic,
  type PublicFetchResult,
} from "@/lib/web/safe-fetch";
import {
  extractFeedEvidence,
  extractJavaScriptEvidence,
  extractPageEvidence,
  extractSourceMapEvidence,
  extractStructuredDocumentEvidence,
  isAllowedByRobots,
  normalizeInventoryUrl,
  parseRobotsDocument,
  parseSitemapDocument,
  redactRedirectUrl,
} from "./discovery";
import {
  commonCrawlIndexQueryUrl,
  latestCommonCrawlIndexUrl,
  normalizeArchiveResourceUrl,
  parseCommonCrawlIndex,
  parseWaybackCdx,
} from "./archive";
import {
  claimUrlCrawlBatch,
  completeFrontierItem,
  failUrlCrawlBatch,
  finishUrlCrawlBatch,
  getUrlCrawlSession,
  parseSessionBaseline,
  parseSessionHosts,
  parseSessionRobots,
  readUrlInventory,
  requeueFrontierItem,
  saveDiscoveries,
  saveVerifiedUrl,
  setRobotsRules,
  setSoft404Baseline,
  type StoredUrlDiscovery,
  type UrlCrawlPrincipal,
  type UrlCrawlSessionRow,
  type UrlFrontierRow,
} from "./store";
import type {
  DiscoveredUrl,
  Soft404Baseline,
  UrlInventoryResponse,
  UrlInventoryState,
} from "./types";
import {
  buildSoft404Baseline,
  resemblesSoft404,
} from "./soft404";

const BATCH_SIZE = 8;
const BATCH_CONCURRENCY = 4;
const MAX_HTML_BYTES = 1_500_000;
const MAX_MACHINE_DOCUMENT_BYTES = 1_000_000;
const MAX_SITEMAP_BYTES = 2_000_000;
const MAX_SITEMAP_DOCUMENTS = 50;
const MAX_URLS_PER_SITEMAP_DOCUMENT = 1_000;

type ItemCounters = {
  blocked: number;
  errors: number;
  pages: number;
  sitemaps: number;
};

type FetchContext = {
  fetcher: typeof fetch;
  resolveAddresses: (hostname: string) => Promise<string[]>;
};

export async function advanceUrlCrawl(
  crawlId: string,
  principal: UrlCrawlPrincipal,
  options: {
    fetcher?: typeof fetch;
    resolveAddresses?: (hostname: string) => Promise<string[]>;
  } = {},
): Promise<UrlInventoryResponse> {
  const claimed = await claimUrlCrawlBatch(crawlId, principal, BATCH_SIZE);
  if (claimed.items.length === 0) {
    if (claimed.session.status === "advancing") {
      await finishUrlCrawlBatch(crawlId, zeroCounters());
    }
    return readUrlInventory(crawlId, principal);
  }

  const dns = new DnsClient({ maxQuestions: 30 });
  const context: FetchContext = {
    fetcher: options.fetcher ?? fetch,
    resolveAddresses:
      options.resolveAddresses ??
      (async (hostname: string) => {
        const [a, aaaa] = await Promise.all([
          dns.queryOptional(hostname, "A"),
          dns.queryOptional(hostname, "AAAA"),
        ]);
        return [...a.records, ...aaaa.records]
          .filter((record) => record.type === "A" || record.type === "AAAA")
          .map((record) => record.data);
      }),
  };

  try {
    const counters = zeroCounters();
    const robotsItems = claimed.items.filter((item) => item.kind === "robots");
    for (const item of robotsItems) {
      mergeCounters(counters, await processItem(claimed.session, item, context));
    }
    let refreshed = await getUrlCrawlSession(crawlId, principal);
    const baselineItems = claimed.items.filter((item) => item.kind === "baseline");
    for (const item of baselineItems) {
      mergeCounters(counters, await processItem(refreshed, item, context));
    }
    refreshed = await getUrlCrawlSession(crawlId, principal);
    const remaining = claimed.items.filter(
      (item) => item.kind !== "robots" && item.kind !== "baseline",
    );
    let pageSlots = Math.max(
      0,
      refreshed.max_pages - refreshed.pages_processed,
    );
    let sitemapSlots = Math.max(
      0,
      MAX_SITEMAP_DOCUMENTS -
        refreshed.sitemap_documents_processed -
        counters.sitemaps,
    );
    const processable: UrlFrontierRow[] = [];
    for (const item of remaining) {
      if (item.kind === "sitemap" && sitemapSlots <= 0) {
        await completeFrontierItem(
          item,
          `The crawl reached its ${MAX_SITEMAP_DOCUMENTS}-sitemap document safety limit.`,
        );
        counters.errors += 1;
        continue;
      }
      if (item.kind !== "page" || pageSlots > 0) {
        processable.push(item);
        if (item.kind === "page") pageSlots -= 1;
        if (item.kind === "sitemap") sitemapSlots -= 1;
      } else {
        await requeueFrontierItem(item);
      }
    }
    const results = await mapWithConcurrency(
      processable,
      BATCH_CONCURRENCY,
      (item) => processItem(refreshed, item, context),
    );
    for (const result of results) mergeCounters(counters, result);
    await finishUrlCrawlBatch(crawlId, counters);
  } catch (error) {
    await failUrlCrawlBatch(crawlId, error);
    throw error;
  }
  return readUrlInventory(crawlId, principal);
}

async function processItem(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  context: FetchContext,
): Promise<ItemCounters> {
  const counters = zeroCounters();
  try {
    if (item.kind !== "robots" && item.kind !== "baseline" && item.kind !== "archive") {
      const rules = parseSessionRobots(session);
      if (isSessionUrl(session, item.url) && !isAllowedByRobots(item.url, rules)) {
        if (item.kind === "page") {
          await saveVerifiedUrl(session, item, {
            canonicalUrl: null,
            confidence: "confirmed",
            contentType: null,
            depth: item.depth,
            redirectUrl: null,
            state: "robots-blocked",
            statusCode: null,
            title: null,
            url: item.url,
          });
        }
        counters.blocked += 1;
        await completeFrontierItem(item, null);
        return counters;
      }
    }
    if (
      item.kind === "sitemap" &&
      session.sitemap_documents_processed + counters.sitemaps >= MAX_SITEMAP_DOCUMENTS
    ) {
      await completeFrontierItem(item, "Sitemap document safety limit reached.");
      counters.errors += 1;
      return counters;
    }

    const fetched = await fetchCrawlResource(item, context);
    if (item.kind === "archive") {
      await processArchive(session, item, fetched);
    } else if (item.kind === "robots") {
      await processRobots(session, item, fetched);
    } else if (item.kind === "baseline") {
      await processBaseline(session, item, fetched);
    } else if (item.kind === "sitemap") {
      counters.sitemaps += 1;
      await processSitemap(session, item, fetched);
    } else if (item.kind === "feed") {
      await processFeed(session, item, fetched);
    } else if (item.kind === "javascript") {
      await processJavaScript(session, item, fetched);
    } else if (item.kind === "source-map") {
      await processSourceMap(session, item, fetched);
    } else if (item.kind === "manifest") {
      await processManifest(session, item, fetched);
    } else {
      counters.pages += 1;
      const state = await processPage(session, item, fetched);
      if (state === "blocked" || state === "auth-required") counters.blocked += 1;
      if (state === "error") counters.errors += 1;
    }
    await completeFrontierItem(item, null);
  } catch (error) {
    const message = errorMessage(error);
    if (item.kind === "page") {
      counters.pages += 1;
      counters.errors += 1;
      await saveVerifiedUrl(session, item, {
        canonicalUrl: null,
        confidence: "confirmed",
        contentType: null,
        depth: item.depth,
        redirectUrl: null,
        state: "error",
        statusCode: null,
        title: null,
        url: item.url,
      });
    } else {
      counters.errors += 1;
    }
    await completeFrontierItem(item, message);
  }
  return counters;
}

async function fetchCrawlResource(
  item: UrlFrontierRow,
  context: FetchContext,
): Promise<PublicFetchResult> {
  return safeFetchPublic(item.url, {
    fetcher: context.fetcher,
    headers: {
      accept:
        item.kind === "page" || item.kind === "baseline"
          ? "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
          : item.kind === "javascript"
            ? "application/javascript,text/javascript,*/*;q=0.2"
            : item.kind === "feed"
              ? "application/atom+xml,application/rss+xml,application/feed+json,application/xml,text/xml,*/*;q=0.2"
              : "application/xml,text/xml,text/plain,application/javascript,application/json;q=0.9,*/*;q=0.5",
      "user-agent": "SenderStackBot/1.0 (+public URL inventory)",
    },
    maxBytes:
      item.kind === "sitemap" || item.kind === "archive"
        ? MAX_SITEMAP_BYTES
        : item.kind === "page" || item.kind === "baseline"
          ? MAX_HTML_BYTES
          : MAX_MACHINE_DOCUMENT_BYTES,
    maxRedirects: 5,
    resolveAddresses: context.resolveAddresses,
    timeoutMs: 8_000,
  });
}

async function processArchive(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) return;
  const body = decodeBody(fetched.body);
  const approvedUrl = normalizeArchiveResourceUrl(fetched.finalUrl);
  if (!approvedUrl) return;
  const url = new URL(approvedUrl);
  if (url.hostname === "index.commoncrawl.org" && url.pathname === "/collinfo.json") {
    const cdxApi = latestCommonCrawlIndexUrl(body);
    const queryUrl = cdxApi ? commonCrawlIndexQueryUrl(cdxApi, session.domain) : null;
    if (!queryUrl) return;
    await saveDiscoveries(session, [{
      confidence: "strong",
      depth: item.depth + 1,
      discoveredFrom: item.url,
      inventory: false,
      kind: "archive",
      priority: 7,
      queue: true,
      source: "common-crawl",
      url: queryUrl,
    }]);
    return;
  }
  const observations = url.hostname === "web.archive.org"
    ? parseWaybackCdx(body, session.domain, parseSessionHosts(session))
    : parseCommonCrawlIndex(body, session.domain, parseSessionHosts(session));
  await saveDiscoveries(
    session,
    observations.map((observation): StoredUrlDiscovery => ({
      archiveFirstSeenAt: observation.firstSeenAt,
      archiveLastSeenAt: observation.lastSeenAt,
      confidence: "indicative",
      depth: 0,
      discoveredFrom: item.url,
      historical: true,
      kind: "page",
      priority: 80,
      queue: true,
      source: observation.source,
      state: "historical-only",
      url: observation.url,
    })),
  );
}

async function processRobots(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) {
    await setRobotsRules(session.id, []);
    return;
  }
  const parsed = parseRobotsDocument(decodeBody(fetched.body));
  await setRobotsRules(session.id, parsed.rules);
  const discoveries: StoredUrlDiscovery[] = [
    ...parsed.sitemaps.map(
      (url): StoredUrlDiscovery => ({
        confidence: "strong",
        depth: 0,
        discoveredFrom: item.url,
        inventory: false,
        kind: "sitemap",
        priority: 2,
        queue: true,
        source: "robots-sitemap",
        url,
      }),
    ),
    ...parsed.declaredPaths.map(
      (rule): StoredUrlDiscovery => ({
        confidence: "strong",
        depth: 1,
        discoveredFrom: item.url,
        kind: "page",
        priority: rule.allow ? 15 : 50,
        queue: rule.allow,
        source: "robots-path",
        state: rule.allow ? "discovered" : "robots-blocked",
        url: new URL(rule.path, item.url).toString(),
      }),
    ),
  ];
  await saveDiscoveries(session, discoveries);
}

async function processBaseline(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  const body = decodeBody(fetched.body);
  await setSoft404Baseline(
    session.id,
    await buildSoft404Baseline(body, fetched.statusCode),
  );
  if (fetched.redirects.length > 0) {
    const final = normalizedAllowedFinalUrl(session, fetched.finalUrl);
    if (final) {
      await saveDiscoveries(session, [
        {
          confidence: "strong",
          depth: 0,
          discoveredFrom: item.url,
          kind: "page",
          priority: 10,
          queue: true,
          source: "redirect",
          url: final,
        },
      ]);
    }
  }
}

async function processSitemap(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) return;
  const contentType = fetched.headers.get("content-type") ?? "";
  const body = decodeBody(fetched.body);
  if (!/(?:xml|text|octet-stream)/i.test(contentType) && !/<(?:urlset|sitemapindex)\b/i.test(body)) {
    return;
  }
  const parsed = parseSitemapDocument(body);
  const rules = parseSessionRobots(session);
  const discoveries: StoredUrlDiscovery[] = [
    ...parsed.sitemapUrls.slice(0, MAX_URLS_PER_SITEMAP_DOCUMENT).map(
      (url): StoredUrlDiscovery => ({
        confidence: "strong",
        depth: item.depth + 1,
        discoveredFrom: item.url,
        inventory: false,
        kind: "sitemap",
        priority: 3,
        queue: true,
        source: "sitemap",
        url,
      }),
    ),
    ...parsed.pageUrls.slice(0, MAX_URLS_PER_SITEMAP_DOCUMENT).map((url): StoredUrlDiscovery => {
      const allowed = safeRobotsCheck(url, rules);
      return {
        confidence: "strong",
        depth: item.depth + 1,
        discoveredFrom: item.url,
        kind: "page",
        priority: 12,
        queue: allowed,
        source: "sitemap",
        state: allowed ? "discovered" : "robots-blocked",
        url,
      };
    }),
  ];
  await saveDiscoveries(session, discoveries);
}

async function processManifest(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) return;
  const body = decodeBody(fetched.body);
  if (looksLikeHtmlDocument(fetched, body)) return;
  const hosts = parseSessionHosts(session);
  const discoveries = extractStructuredDocumentEvidence(body, fetched.finalUrl, hosts);
  await savePageDiscoveries(session, item, discoveries);
}

async function processFeed(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) return;
  const body = decodeBody(fetched.body);
  const contentType = fetched.headers.get("content-type") ?? "";
  if (
    looksLikeHtmlDocument(fetched, body) ||
    (!/(?:atom|feed\+json|json|rss|xml)/i.test(contentType) &&
      !/^\s*(?:<\?xml[\s\S]{0,200})?<(?:feed|rss)\b/i.test(body) &&
      !/^\s*\{/.test(body))
  ) {
    return;
  }
  await savePageDiscoveries(
    session,
    item,
    extractFeedEvidence(
      body,
      fetched.finalUrl,
      parseSessionHosts(session),
    ),
  );
}

async function processJavaScript(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) return;
  const body = decodeBody(fetched.body);
  if (looksLikeHtmlDocument(fetched, body)) return;
  const pageUrl = `https://${session.domain}/`;
  const discoveries = [
    ...extractJavaScriptEvidence(body, fetched.finalUrl, parseSessionHosts(session)),
    ...apiDiscoveries(
      discoverApiSurfaceFromJavaScript(body.slice(0, 350_000), {
        domain: session.domain,
        observedAt: new Date().toISOString(),
        pageUrl,
        sourceType: "javascript",
        sourceUrl: fetched.finalUrl,
      }),
    ),
  ];
  await savePageDiscoveries(session, item, discoveries);
}

async function processSourceMap(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<void> {
  if (fetched.statusCode < 200 || fetched.statusCode >= 300) return;
  const body = decodeBody(fetched.body);
  if (looksLikeHtmlDocument(fetched, body) || !/^\s*\{/.test(body)) return;
  const pageUrl = `https://${session.domain}/`;
  const discoveries = [
    ...extractSourceMapEvidence(body, fetched.finalUrl, parseSessionHosts(session)),
    ...apiDiscoveries(
      discoverApiSurfaceFromSourceMap(body.slice(0, 750_000), {
        domain: session.domain,
        observedAt: new Date().toISOString(),
        pageUrl,
        sourceMapUrl: fetched.finalUrl,
      }),
    ),
  ];
  await savePageDiscoveries(session, item, discoveries);
}

async function processPage(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  fetched: PublicFetchResult,
): Promise<UrlInventoryState> {
  const body = decodeBody(fetched.body);
  const challenge = detectWebChallenge({
    body,
    headers: fetched.headers,
    statusCode: fetched.statusCode,
  });
  const contentType = fetched.headers.get("content-type");
  const html = /html|xhtml/i.test(contentType ?? "") || /^\s*<!doctype html|^\s*<html/i.test(body);
  const evidence = html
    ? extractPageEvidence(body, fetched.finalUrl, parseSessionHosts(session))
    : { canonicalUrl: null, discoveries: [], title: null };
  if (html) {
    evidence.discoveries.push(
      ...apiDiscoveries(
        discoverApiSurfaceFromHtml(body.slice(0, 750_000), {
          domain: session.domain,
          observedAt: new Date().toISOString(),
          pageUrl: fetched.finalUrl,
        }),
      ),
    );
  }
  const baseline = parseSessionBaseline(session);
  const state = await classifyPage(fetched, body, evidence.title, baseline, challenge.detected);
  const redirectUrl = fetched.redirects.length > 0
    ? redactRedirectUrl(fetched.finalUrl)
    : null;

  await saveVerifiedUrl(session, item, {
    canonicalUrl: evidence.canonicalUrl,
    confidence: "confirmed",
    contentType,
    depth: item.depth,
    redirectUrl,
    state,
    statusCode: fetched.statusCode,
    title: evidence.title,
    url: item.url,
  });

  if (fetched.redirects.length > 0) {
    const final = normalizedAllowedFinalUrl(session, fetched.finalUrl);
    if (final && final !== item.url) {
      evidence.discoveries.unshift({
        confidence: "confirmed",
        kind: "page",
        source: "redirect",
        url: final,
      });
    }
  }
  if (state !== "blocked" && state !== "auth-required" && state !== "soft-404") {
    await savePageDiscoveries(session, item, evidence.discoveries);
  }
  return state;
}

async function savePageDiscoveries(
  session: UrlCrawlSessionRow,
  item: UrlFrontierRow,
  discoveries: DiscoveredUrl[],
): Promise<void> {
  const rules = parseSessionRobots(session);
  await saveDiscoveries(
    session,
    discoveries.map((discovery): StoredUrlDiscovery => {
      const allowed = discovery.kind === "route-pattern"
        ? false
        : safeRobotsCheck(discovery.url, rules);
      return {
        confidence: discovery.confidence,
        depth: item.depth + 1,
        discoveredFrom: item.url,
        kind: discovery.kind,
        priority: discovery.kind === "manifest" ? 8 : 20,
        queue: allowed,
        source: discovery.source,
        state:
          discovery.kind === "route-pattern"
            ? "route-pattern"
            : allowed
              ? "discovered"
              : "robots-blocked",
        url: discovery.url,
      };
    }),
  );
}

async function classifyPage(
  fetched: PublicFetchResult,
  body: string,
  title: string | null,
  baseline: Soft404Baseline | null,
  challenged: boolean,
): Promise<UrlInventoryState> {
  if (challenged) return "blocked";
  if ([401, 407].includes(fetched.statusCode)) return "auth-required";
  if ([403, 429].includes(fetched.statusCode)) return "blocked";
  if ([404, 410].includes(fetched.statusCode)) return "not-found";
  if (fetched.statusCode >= 500) return "error";
  if (
    baseline &&
    fetched.statusCode >= 200 &&
    fetched.statusCode < 400 &&
    (await resemblesSoft404(body, title, baseline))
  ) {
    return "soft-404";
  }
  if (fetched.redirects.length > 0) return "redirect";
  return fetched.statusCode >= 200 && fetched.statusCode < 400
    ? "live"
    : "error";
}

function normalizedAllowedFinalUrl(
  session: UrlCrawlSessionRow,
  url: string,
): string | null {
  return normalizeInventoryUrl(
    url,
    `https://${session.domain}/`,
    parseSessionHosts(session),
  );
}

function safeRobotsCheck(url: string, rules: ReturnType<typeof parseSessionRobots>): boolean {
  try {
    return isAllowedByRobots(url, rules);
  } catch {
    return false;
  }
}

function apiDiscoveries(endpoints: ApiEndpointEvidence[]): DiscoveredUrl[] {
  return endpoints
    .filter((endpoint) => endpoint.firstParty && endpoint.protocol === "http")
    .map((endpoint): DiscoveredUrl => ({
      confidence: endpoint.confidence,
      kind: "route-pattern",
      source: "api-surface",
      url: endpoint.urlTemplate,
    }));
}

function isSessionUrl(session: UrlCrawlSessionRow, value: string): boolean {
  try {
    return parseSessionHosts(session).includes(new URL(value).hostname.toLowerCase());
  } catch {
    return false;
  }
}

function looksLikeHtmlDocument(fetched: PublicFetchResult, body: string): boolean {
  return /(?:text\/html|application\/xhtml\+xml)/i.test(
    fetched.headers.get("content-type") ?? "",
  ) || /^\s*(?:<!doctype\s+html|<html\b)/i.test(body);
}

function zeroCounters(): ItemCounters {
  return { blocked: 0, errors: 0, pages: 0, sitemaps: 0 };
}

function mergeCounters(target: ItemCounters, source: ItemCounters): void {
  target.blocked += source.blocked;
  target.errors += source.errors;
  target.pages += source.pages;
  target.sitemaps += source.sitemaps;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "The public resource could not be processed.";
}
