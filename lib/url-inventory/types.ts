export const URL_CRAWL_DEFAULT_MAX_PAGES = 500;
export const URL_CRAWL_MAX_PAGES = 1_000;
export const URL_CRAWL_DEFAULT_MAX_DEPTH = 6;

export type UrlCrawlStatus =
  | "advancing"
  | "complete"
  | "failed"
  | "limit-reached"
  | "running";

export type UrlFrontierKind = "baseline" | "manifest" | "page" | "robots" | "sitemap";

export type UrlDiscoverySource =
  | "alternate"
  | "canonical"
  | "crawl-link"
  | "form-action"
  | "framework-manifest"
  | "homepage"
  | "json-ld"
  | "meta-refresh"
  | "public-archive"
  | "redirect"
  | "robots-path"
  | "robots-sitemap"
  | "scan-page"
  | "scan-sitemap"
  | "sitemap";

export type UrlInventoryState =
  | "auth-required"
  | "blocked"
  | "discovered"
  | "error"
  | "historical-only"
  | "live"
  | "not-found"
  | "redirect"
  | "robots-blocked"
  | "route-pattern"
  | "soft-404";

export type UrlConfidence = "confirmed" | "indicative" | "strong";

export type RobotsRule = {
  allow: boolean;
  path: string;
};

export type Soft404Baseline = {
  bodyHash: string;
  bodyLength: number;
  statusCode: number;
  title: string | null;
};

export type UrlInventoryRecord = {
  canonicalUrl: string | null;
  confidence: UrlConfidence;
  contentType: string | null;
  crawlDepth: number;
  discoverySources: UrlDiscoverySource[];
  discoveredFrom: string | null;
  firstSeenAt: string;
  historical: boolean;
  lastCheckedAt: string | null;
  lastSeenAt: string;
  normalizedPath: string;
  redirectUrl: string | null;
  state: UrlInventoryState;
  statusCode: number | null;
  title: string | null;
  url: string;
};

export type UrlCrawlCoverage = {
  blockedCount: number;
  errorCount: number;
  exhaustive: false;
  frontierRemaining: number;
  limitReason: string | null;
  maxDepth: number;
  maxPages: number;
  pagesProcessed: number;
  sitemapDocumentsProcessed: number;
  sourceExhausted: boolean;
  urlsDiscovered: number;
};

export type UrlCrawlSession = {
  completedAt: string | null;
  crawlId: string;
  domain: string;
  error: string | null;
  startedAt: string;
  status: UrlCrawlStatus;
  updatedAt: string;
};

export type UrlInventoryResponse = {
  coverage: UrlCrawlCoverage | null;
  records: UrlInventoryRecord[];
  session: UrlCrawlSession | null;
};

export type DiscoveredUrl = {
  confidence: UrlConfidence;
  kind: UrlFrontierKind | "route-pattern";
  source: UrlDiscoverySource;
  url: string;
};

export type ExtractedPageEvidence = {
  canonicalUrl: string | null;
  discoveries: DiscoveredUrl[];
  title: string | null;
};
