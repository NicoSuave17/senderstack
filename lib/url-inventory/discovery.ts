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
const NON_PAGE_EXTENSION = /\.(?:7z|avi|avif|bmp|css|csv|docx?|eot|exe|gif|gz|ico|jpe?g|m4a|map|mov|mp3|mp4|mpeg|otf|pdf|png|pptx?|rar|rss|svg|tar|tgz|tiff?|ttf|txt|wav|webm|webp|woff2?|xlsx?|xml|zip)$/i;
const MANIFEST_HINT = /(?:_buildManifest|_ssgManifest|routes-manifest|page-data|app-data|route-rules|manifest\.json)/i;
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
  const add = (
    rawUrl: string,
    source: UrlDiscoverySource,
    kind: UrlFrontierKind | "route-pattern" = "page",
  ) => {
    const normalized = normalizeInventoryUrl(rawUrl, baseUrl, allowedHosts);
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
    if (!href) continue;
    if (rel.includes("canonical")) add(href, "canonical");
    if (rel.includes("alternate")) add(href, "alternate");
  }
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    if (attributeValue(tag, "http-equiv")?.toLowerCase() !== "refresh") continue;
    const content = attributeValue(tag, "content") ?? "";
    const url = content.match(/(?:^|;)\s*url\s*=\s*["']?([^"';]+)/i)?.[1];
    if (url) add(url, "meta-refresh");
  }

  for (const match of html.matchAll(/<script\b[^>]*\bsrc\s*=\s*(["'])(.*?)\1/gi)) {
    if (MANIFEST_HINT.test(match[2])) add(match[2], "framework-manifest", "manifest");
  }

  const nextData = html.match(
    /<script\b[^>]*\bid\s*=\s*(["'])__NEXT_DATA__\1[^>]*>([\s\S]*?)<\/script>/i,
  )?.[2];
  if (nextData) {
    try {
      const buildId = Reflect.get(JSON.parse(nextData) as object, "buildId");
      if (typeof buildId === "string" && /^[a-zA-Z0-9_-]{1,160}$/.test(buildId)) {
        add(`/_next/static/${buildId}/_buildManifest.js`, "framework-manifest", "manifest");
        add(`/_next/static/${buildId}/_ssgManifest.js`, "framework-manifest", "manifest");
      }
    } catch {
      // Invalid embedded framework data is ignored; ordinary links still count.
    }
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
