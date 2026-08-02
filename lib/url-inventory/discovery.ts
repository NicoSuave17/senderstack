import type {
  DiscoveredUrl,
  ExtractedPageEvidence,
  RobotsRule,
  UrlDiscoverySource,
  UrlFrontierKind,
} from "./types";

const TRACKING_PARAMETERS = new Set([
  "_ga",
  "_gl",
  "dclid",
  "fbclid",
  "gclid",
  "gbraid",
  "mc_cid",
  "mc_eid",
  "msclkid",
  "ref",
  "referrer",
  "source",
  "vero_conv",
  "vero_id",
  "wbraid",
]);

const SENSITIVE_PARAMETERS = /(?:access|auth|code|credential|email|jwt|key|nonce|oauth|password|secret|session|signature|token)/i;
const NON_PAGE_EXTENSION = /\.(?:7z|avi|avif|bmp|css|csv|docx?|eot|exe|gif|gz|ico|jpe?g|js|json|m4a|map|mjs|mov|mp3|mp4|mpeg|otf|pdf|png|pptx?|rar|rss|svg|tar|tgz|tiff?|ttf|txt|wav|webm|webmanifest|webp|woff2?|xlsx?|xml|zip)$/i;
const MANIFEST_HINT = /(?:_buildManifest|_ssgManifest|routes-manifest|page-data|app-data|route-rules|manifest\.json)/i;
const JAVASCRIPT_PATH = /\.(?:js|mjs)(?:$|[?#])/i;
const FEED_TYPE = /(?:application|text)\/(?:atom\+xml|feed\+json|rss\+xml)|application\/json\+feed/i;
const MAX_DISCOVERIES_PER_DOCUMENT = 500;

export function normalizeInventoryUrl(
  value: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): string | null {
  let parsed: URL;
  try {
    parsed = new URL(decodeHtml(value.trim()), baseUrl);
  } catch {
    return null;
  }
  if (parsed.protocol === "http:") parsed.protocol = "https:";
  if (parsed.protocol !== "https:") return null;
  if (!allowedHosts.includes(parsed.hostname.toLowerCase())) return null;
  parsed.hash = "";
  parsed.username = "";
  parsed.password = "";
  parsed.hostname = parsed.hostname.toLowerCase();
  parsed.pathname = normalizePath(parsed.pathname);

  const parameterNames = [...parsed.searchParams.keys()];
  if (parameterNames.some((name) => SENSITIVE_PARAMETERS.test(name))) {
    parsed.search = "";
  } else {
    for (const name of parameterNames) {
      if (name.toLowerCase().startsWith("utm_") || TRACKING_PARAMETERS.has(name.toLowerCase())) {
        parsed.searchParams.delete(name);
      }
    }
    parsed.searchParams.sort();
  }
  return parsed.toString();
}

export function normalizedPath(url: string): string {
  const parsed = new URL(url);
  const names = [...new Set(parsed.searchParams.keys())].sort();
  return names.length === 0
    ? parsed.pathname
    : `${parsed.pathname}?${names.map((name) => `${name}={value}`).join("&")}`;
}

export function inventoryUrlIdentity(url: string): string {
  const parsed = new URL(url);
  return `${parsed.origin}${normalizedPath(url)}`;
}

export function redactRedirectUrl(value: string): string | null {
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:") return null;
    const names = [...new Set(parsed.searchParams.keys())].sort();
    const query = names.length > 0
      ? `?${names.map((name) => `${encodeURIComponent(name)}={value}`).join("&")}`
      : "";
    return `${parsed.origin}${parsed.pathname}${query}`;
  } catch {
    return null;
  }
}

export function extractPageEvidence(
  html: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): ExtractedPageEvidence {
  const discoveries = new Map<string, DiscoveredUrl>();
  const baseTag = html.match(/<base\b[^>]*>/i)?.[0] ?? "";
  const declaredBase = attributeValue(baseTag, "href");
  const documentBase = declaredBase
    ? normalizeInventoryUrl(declaredBase, baseUrl, allowedHosts) ?? baseUrl
    : baseUrl;
  const add = (
    rawUrl: string,
    source: UrlDiscoverySource,
    kind: UrlFrontierKind | "route-pattern" = "page",
  ) => {
    const normalized = normalizeInventoryUrl(rawUrl, documentBase, allowedHosts);
    if (!normalized) return;
    const key = `${source}:${kind}:${normalized}`;
    if (!discoveries.has(key) && discoveries.size < MAX_DISCOVERIES_PER_DOCUMENT) {
      discoveries.set(key, {
        confidence: source === "crawl-link" ? "strong" : "indicative",
        kind,
        source,
        url: normalized,
      });
    }
  };

  for (const match of html.matchAll(/<a\b[^>]*\bhref\s*=\s*(["'])(.*?)\1/gi)) {
    add(match[2], "crawl-link");
  }
  for (const match of html.matchAll(/<form\b[^>]*\baction\s*=\s*(["'])(.*?)\1/gi)) {
    add(match[2], "form-action");
  }
  for (const match of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    const href = attributeValue(tag, "href");
    const rel = attributeValue(tag, "rel")?.toLowerCase().split(/\s+/) ?? [];
    const type = attributeValue(tag, "type") ?? "";
    const as = attributeValue(tag, "as")?.toLowerCase() ?? "";
    if (!href) continue;
    if (rel.includes("canonical")) add(href, "canonical");
    if (rel.includes("next") || rel.includes("prev")) add(href, "pagination");
    if (rel.includes("sitemap")) add(href, "html-sitemap", "sitemap");
    if (rel.includes("manifest")) add(href, "web-app-manifest", "manifest");
    if (rel.includes("serviceworker")) add(href, "service-worker", "javascript");
    if (rel.includes("alternate")) {
      add(href, FEED_TYPE.test(type) ? "feed" : "alternate", FEED_TYPE.test(type) ? "feed" : "page");
    }
    if (
      rel.includes("modulepreload") ||
      (rel.includes("preload") && (as === "script" || JAVASCRIPT_PATH.test(href)))
    ) {
      add(href, "javascript-bundle", "javascript");
    }
  }
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    if (attributeValue(tag, "http-equiv")?.toLowerCase() !== "refresh") continue;
    const content = attributeValue(tag, "content") ?? "";
    const url = content.match(/(?:^|;)\s*url\s*=\s*["']?([^"';]+)/i)?.[1];
    if (url) add(url, "meta-refresh");
  }

  for (const match of html.matchAll(/<script\b[^>]*\bsrc\s*=\s*(["'])(.*?)\1/gi)) {
    add(
      match[2],
      MANIFEST_HINT.test(match[2]) ? "framework-manifest" : "javascript-bundle",
      MANIFEST_HINT.test(match[2]) ? "manifest" : "javascript",
    );
  }

  for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attributes = match[1] ?? "";
    const type = attributeValue(attributes, "type")?.toLowerCase() ?? "";
    if (attributeValue(attributes, "src") || /(?:ld\+json|importmap|application\/json)/i.test(type)) {
      continue;
    }
    for (const discovery of extractJavaScriptEvidence(match[2] ?? "", documentBase, allowedHosts)) {
      const key = `${discovery.source}:${discovery.kind}:${discovery.url}`;
      if (!discoveries.has(key) && discoveries.size < MAX_DISCOVERIES_PER_DOCUMENT) {
        discoveries.set(key, discovery);
      }
    }
  }

  const nextData = html.match(
    /<script\b[^>]*\bid\s*=\s*(["'])__NEXT_DATA__\1[^>]*>([\s\S]*?)<\/script>/i,
  )?.[2];
  if (nextData) {
    try {
      const payload = JSON.parse(nextData) as object;
      const buildId = Reflect.get(payload, "buildId");
      if (typeof buildId === "string" && /^[a-zA-Z0-9_-]{1,160}$/.test(buildId)) {
        add(`/_next/static/${buildId}/_buildManifest.js`, "framework-manifest", "manifest");
        add(`/_next/static/${buildId}/_ssgManifest.js`, "framework-manifest", "manifest");
      }
      const page = Reflect.get(payload, "page");
      if (typeof page === "string") add(page, "framework-manifest");
    } catch {
      // Invalid embedded framework data is ignored; ordinary links still count.
    }
  }

  if (/\b(?:___gatsby|gatsby-focus-wrapper)\b/i.test(html)) {
    add("/page-data/app-data.json", "framework-manifest", "manifest");
  }

  for (const match of html.matchAll(
    /<script\b[^>]*\btype\s*=\s*(["'])application\/ld\+json\1[^>]*>([\s\S]*?)<\/script>/gi,
  )) {
    try {
      collectJsonLdUrls(JSON.parse(match[2]), (url) => add(url, "json-ld"));
    } catch {
      // Malformed structured data must not break the crawl.
    }
  }

  const canonical = [...discoveries.values()].find(
    (item) => item.source === "canonical",
  )?.url ?? null;
  return {
    canonicalUrl: canonical,
    discoveries: [...discoveries.values()],
    title: cleanText(html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? "") || null,
  };
}

export function extractManifestRoutes(
  body: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): DiscoveredUrl[] {
  const discoveries = new Map<string, DiscoveredUrl>();
  const patterns = [
    /["'`](https:\/\/[^"'`\s<>]{1,500}|\/[^"'`\s<>]{0,499})["'`]/g,
    /(?:path|route|pathname)\s*:\s*["'`]([^"'`]{1,500})["'`]/gi,
  ];
  for (const pattern of patterns) {
    for (const match of body.matchAll(pattern)) {
      const raw = decodeJavaScriptString(match[1]);
      if (!looksLikePageRoute(raw)) continue;
      const normalized = normalizeInventoryUrl(raw, baseUrl, allowedHosts);
      if (!normalized) continue;
      const routePattern = /(?:\[[^\]]+\]|:[a-zA-Z][\w-]*|\{[^}]+\})/.test(
        decodeURIComponent(new URL(normalized).pathname),
      );
      const kind = routePattern ? "route-pattern" : "page";
      discoveries.set(`${kind}:${normalized}`, {
        confidence: "indicative",
        kind,
        source: "framework-manifest",
        url: normalized,
      });
      if (discoveries.size >= MAX_DISCOVERIES_PER_DOCUMENT) break;
    }
  }
  return [...discoveries.values()];
}

export function extractJavaScriptEvidence(
  body: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): DiscoveredUrl[] {
  const discoveries = new Map<string, DiscoveredUrl>();
  const add = (
    raw: string,
    source: UrlDiscoverySource,
    kind: UrlFrontierKind | "route-pattern",
  ) => {
    const normalized = normalizeInventoryUrl(
      decodeJavaScriptString(raw.trim()),
      baseUrl,
      allowedHosts,
    );
    if (!normalized) return;
    const key = `${source}:${kind}:${normalized}`;
    if (!discoveries.has(key) && discoveries.size < MAX_DISCOVERIES_PER_DOCUMENT) {
      discoveries.set(key, { confidence: "indicative", kind, source, url: normalized });
    }
  };
  const addRoute = (raw: string, propertyRoute = false) => {
    let candidate = decodeJavaScriptString(raw.trim());
    if (
      propertyRoute &&
      candidate &&
      !candidate.startsWith("/") &&
      !candidate.startsWith("https://")
    ) {
      candidate = `/${candidate}`;
    }
    if (!looksLikePageRoute(candidate)) return;
    const normalized = normalizeInventoryUrl(candidate, baseUrl, allowedHosts);
    if (!normalized) return;
    const pathname = decodeURIComponent(new URL(normalized).pathname);
    add(
      candidate,
      "javascript-route",
      /(?:\[[^\]]+\]|:[a-zA-Z][\w-]*|\{[^}]+\}|\*)/.test(pathname)
        ? "route-pattern"
        : "page",
    );
  };

  for (const match of body.matchAll(
    /(?:path|route|pathname|href|to)\s*[:=]\s*["'`]([^"'`]{1,500})["'`]/gi,
  )) {
    addRoute(match[1] ?? "", true);
  }
  for (const match of body.matchAll(
    /["'`](https:\/\/[^"'`\s<>]{1,500}|\/(?!\/)[^"'`\s<>]{0,499})["'`]/g,
  )) {
    addRoute(match[1] ?? "");
  }

  const importPatterns = [
    /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g,
    /\b(?:import|export)\s*(?!\()(?:[^;"']{0,500}?\bfrom\s*)?["']([^"']+)["']/g,
    /\bimportScripts\s*\(\s*["']([^"']+)["']/g,
    /["']([^"']+\.(?:js|mjs)(?:\?[^"']*)?)["']/g,
  ];
  for (const pattern of importPatterns) {
    for (const match of body.matchAll(pattern)) {
      const value = match[1] ?? "";
      if (!JAVASCRIPT_PATH.test(value)) continue;
      add(value, "javascript-import", "javascript");
    }
  }

  for (const match of body.matchAll(
    /(?:navigator\.)?serviceWorker\.register\s*\(\s*["']([^"']+)["']/gi,
  )) {
    add(match[1] ?? "", "service-worker", "javascript");
  }
  for (const match of body.matchAll(/[#@]\s*sourceMappingURL=([^\s*]+)/gi)) {
    const value = match[1]?.trim() ?? "";
    if (!value.startsWith("data:")) add(value, "source-map", "source-map");
  }
  return [...discoveries.values()];
}

export function extractSourceMapEvidence(
  body: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): DiscoveredUrl[] {
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    return [];
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return [];
  const contents = Reflect.get(payload, "sourcesContent");
  if (!Array.isArray(contents)) return [];
  const discoveries = new Map<string, DiscoveredUrl>();
  let inspected = 0;
  for (const value of contents.slice(0, 24)) {
    if (typeof value !== "string" || inspected >= 500_000) continue;
    const bounded = value.slice(0, 500_000 - inspected);
    inspected += bounded.length;
    for (const discovery of extractJavaScriptEvidence(bounded, baseUrl, allowedHosts)) {
      if (discovery.kind === "javascript" || discovery.kind === "source-map") continue;
      const sourced = { ...discovery, source: "source-map" as const };
      discoveries.set(`${sourced.kind}:${sourced.url}`, sourced);
      if (discoveries.size >= MAX_DISCOVERIES_PER_DOCUMENT) return [...discoveries.values()];
    }
  }
  return [...discoveries.values()];
}

export function extractStructuredDocumentEvidence(
  body: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): DiscoveredUrl[] {
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    return extractManifestRoutes(body, baseUrl, allowedHosts);
  }
  const discoveries = new Map<string, DiscoveredUrl>();
  const routeKeys = new Set([
    "action",
    "href",
    "id",
    "matchPath",
    "pagePath",
    "path",
    "pathname",
    "route",
    "start_url",
    "url",
  ]);
  const walk = (value: unknown, key: string | null = null) => {
    if (discoveries.size >= MAX_DISCOVERIES_PER_DOCUMENT) return;
    if (typeof value === "string") {
      const decoded = decodeJavaScriptString(value);
      const routeValue = key && routeKeys.has(key) &&
        decoded &&
        !decoded.startsWith("/") &&
        !decoded.startsWith("https://")
        ? `/${decoded}`
        : decoded;
      const normalized = normalizeInventoryUrl(routeValue, baseUrl, allowedHosts);
      if (!normalized) return;
      if (JAVASCRIPT_PATH.test(decoded)) {
        discoveries.set(`javascript:${normalized}`, {
          confidence: "indicative",
          kind: "javascript",
          source: "framework-manifest",
          url: normalized,
        });
      } else if (key && routeKeys.has(key) && looksLikePageRoute(routeValue)) {
        const pathname = decodeURIComponent(new URL(normalized).pathname);
        const dynamic = /(?:\[[^\]]+\]|:[a-zA-Z][\w-]*|\{[^}]+\}|\*)/.test(pathname);
        discoveries.set(`${dynamic ? "route-pattern" : "page"}:${normalized}`, {
          confidence: "indicative",
          kind: dynamic ? "route-pattern" : "page",
          source: "web-app-manifest",
          url: normalized,
        });
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const nested of value) walk(nested, key);
      return;
    }
    if (!value || typeof value !== "object") return;
    for (const [nestedKey, nested] of Object.entries(value)) walk(nested, nestedKey);
  };
  walk(payload);
  for (const discovery of extractManifestRoutes(body, baseUrl, allowedHosts)) {
    discoveries.set(`${discovery.kind}:${discovery.url}`, discovery);
  }
  return [...discoveries.values()].slice(0, MAX_DISCOVERIES_PER_DOCUMENT);
}

export function extractFeedEvidence(
  body: string,
  baseUrl: string,
  allowedHosts: readonly string[],
): DiscoveredUrl[] {
  const discoveries = new Map<string, DiscoveredUrl>();
  const add = (raw: string) => {
    const normalized = normalizeInventoryUrl(raw, baseUrl, allowedHosts);
    if (!normalized || !looksLikePageRoute(normalized)) return;
    discoveries.set(inventoryUrlIdentity(normalized), {
      confidence: "strong",
      kind: "page",
      source: "feed",
      url: normalized,
    });
  };
  for (const match of body.matchAll(/<link\b[^>]*\bhref\s*=\s*(["'])(.*?)\1[^>]*>/gi)) {
    add(match[2] ?? "");
  }
  for (const match of body.matchAll(/<link\b[^>]*>([\s\S]*?)<\/link>/gi)) {
    add(decodeHtml(match[1]?.trim() ?? ""));
  }
  for (const match of body.matchAll(/<guid\b[^>]*>([\s\S]*?)<\/guid>/gi)) {
    add(decodeHtml(match[1]?.trim() ?? ""));
  }
  try {
    const payload = JSON.parse(body) as unknown;
    collectFeedJsonUrls(payload, add);
  } catch {
    // XML feeds are expected; invalid JSON is not an error.
  }
  return [...discoveries.values()].slice(0, MAX_DISCOVERIES_PER_DOCUMENT);
}

export function parseSitemapDocument(body: string): {
  sitemapUrls: string[];
  pageUrls: string[];
} {
  const locations = [...body.matchAll(/<loc\b[^>]*>([\s\S]*?)<\/loc>/gi)]
    .map((match) => decodeHtml(match[1].trim()))
    .filter(Boolean)
    .slice(0, 5_000);
  return /<sitemapindex\b/i.test(body)
    ? { pageUrls: [], sitemapUrls: locations }
    : { pageUrls: locations, sitemapUrls: [] };
}

export function parseRobotsDocument(body: string): {
  declaredPaths: Array<{ allow: boolean; path: string }>;
  rules: RobotsRule[];
  sitemaps: string[];
} {
  const lines = body
    .split(/\r?\n/)
    .map((line) => line.replace(/\s+#.*$/, "").trim())
    .filter(Boolean);
  const groups: Array<{ agents: string[]; rules: RobotsRule[] }> = [];
  const sitemaps: string[] = [];
  let current: { agents: string[]; rules: RobotsRule[] } | null = null;
  let seenRule = false;

  for (const line of lines) {
    const separator = line.indexOf(":");
    if (separator < 0) continue;
    const key = line.slice(0, separator).trim().toLowerCase();
    const value = line.slice(separator + 1).trim();
    if (key === "sitemap" && value) {
      sitemaps.push(value);
      continue;
    }
    if (key === "user-agent") {
      if (!current || seenRule) {
        current = { agents: [], rules: [] };
        groups.push(current);
        seenRule = false;
      }
      current.agents.push(value.toLowerCase());
      continue;
    }
    if ((key === "allow" || key === "disallow") && current) {
      seenRule = true;
      if (!value && key === "disallow") continue;
      current.rules.push({ allow: key === "allow", path: value });
    }
  }

  const specific = groups.filter((group) =>
    group.agents.some((agent) => agent === "senderstackbot" || agent === "senderstack"),
  );
  const selected = specific.length > 0
    ? specific
    : groups.filter((group) => group.agents.includes("*"));
  const rules = selected.flatMap((group) => group.rules);
  return {
    declaredPaths: rules.filter((rule) => isConcreteRobotsPath(rule.path)),
    rules,
    sitemaps: [...new Set(sitemaps)],
  };
}

export function isAllowedByRobots(url: string, rules: readonly RobotsRule[]): boolean {
  const candidate = `${new URL(url).pathname}${new URL(url).search}`;
  const matches = rules
    .map((rule) => ({ ...rule, matchLength: robotsMatchLength(candidate, rule.path) }))
    .filter((rule) => rule.matchLength >= 0)
    .sort((left, right) => right.matchLength - left.matchLength || Number(right.allow) - Number(left.allow));
  return matches[0]?.allow ?? true;
}

export function looksLikePageRoute(value: string): boolean {
  if (!(value.startsWith("/") || value.startsWith("https://"))) return false;
  if (/^(?:\/\/|\/(?:api|_next\/static|_nuxt)\/)/i.test(value)) return false;
  const path = value.startsWith("https://") ? new URL(value).pathname : value.split(/[?#]/)[0];
  return !NON_PAGE_EXTENSION.test(path);
}

function attributeValue(tag: string, name: string): string | null {
  const match = tag.match(new RegExp(`\\b${name}\\s*=\\s*(["'])(.*?)\\1`, "i"));
  return match?.[2] ? decodeHtml(match[2]) : null;
}

function collectJsonLdUrls(value: unknown, add: (value: string) => void): void {
  if (Array.isArray(value)) {
    for (const item of value) collectJsonLdUrls(item, add);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, nested] of Object.entries(value)) {
    if (["url", "@id", "sameAs", "contentUrl", "embedUrl"].includes(key)) {
      if (typeof nested === "string") add(nested);
      if (Array.isArray(nested)) {
        for (const item of nested) if (typeof item === "string") add(item);
      }
    }
    collectJsonLdUrls(nested, add);
  }
}

function collectFeedJsonUrls(value: unknown, add: (value: string) => void): void {
  if (Array.isArray(value)) {
    for (const nested of value) collectFeedJsonUrls(nested, add);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, nested] of Object.entries(value)) {
    if (["external_url", "feed_url", "home_page_url", "url"].includes(key) && typeof nested === "string") {
      add(nested);
    }
    collectFeedJsonUrls(nested, add);
  }
}

function robotsMatchLength(candidate: string, pattern: string): number {
  if (!pattern) return -1;
  const anchored = pattern.endsWith("$");
  const raw = anchored ? pattern.slice(0, -1) : pattern;
  const expression = raw
    .split("*")
    .map(escapeRegExp)
    .join(".*");
  const regex = new RegExp(`^${expression}${anchored ? "$" : ""}`);
  return regex.test(candidate) ? raw.replaceAll("*", "").length : -1;
}

function isConcreteRobotsPath(path: string): boolean {
  return path.startsWith("/") && !/[*$]/.test(path);
}

function normalizePath(path: string): string {
  const compact = path.replace(/\/{2,}/g, "/");
  if (compact === "/") return compact;
  return compact.endsWith("/") ? compact : compact;
}

function decodeHtml(value: string): string {
  return value
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">");
}

function decodeJavaScriptString(value: string): string {
  return value
    .replaceAll("\\/", "/")
    .replace(/\\u([0-9a-f]{4})/gi, (_, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

function cleanText(value: string): string {
  return decodeHtml(value.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim()).slice(0, 300);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
