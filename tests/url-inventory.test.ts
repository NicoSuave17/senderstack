import assert from "node:assert/strict";
import test from "node:test";
import {
  extractFeedEvidence,
  extractJavaScriptEvidence,
  extractManifestRoutes,
  extractPageEvidence,
  extractSourceMapEvidence,
  extractStructuredDocumentEvidence,
  inventoryUrlIdentity,
  isAllowedByRobots,
  normalizeInventoryUrl,
  parseRobotsDocument,
  parseSitemapDocument,
  redactRedirectUrl,
} from "../lib/url-inventory/discovery";
import {
  buildWaybackCdxUrl,
  commonCrawlIndexQueryUrl,
  latestCommonCrawlIndexUrl,
  normalizeArchiveResourceUrl,
  parseCommonCrawlIndex,
  parseWaybackCdx,
} from "../lib/url-inventory/archive";
import {
  buildSoft404Baseline,
  resemblesSoft404,
} from "../lib/url-inventory/soft404";
import { safeFetchPublic } from "../lib/web/safe-fetch";

test("normalizes same-site URLs, upgrades HTTP, and removes tracking or sensitive query data", () => {
  const hosts = ["example.com", "www.example.com"];
  assert.equal(
    normalizeInventoryUrl(
      "http://www.example.com/pricing?utm_source=test&plan=team#top",
      "https://example.com/",
      hosts,
    ),
    "https://www.example.com/pricing?plan=team",
  );
  assert.equal(
    normalizeInventoryUrl(
      "/reset?token=secret-value&return=/account",
      "https://example.com/",
      hosts,
    ),
    "https://example.com/reset",
  );
  assert.equal(
    normalizeInventoryUrl(
      "https://outside.example/path",
      "https://example.com/",
      hosts,
    ),
    null,
  );
  assert.equal(
    inventoryUrlIdentity("https://example.com/catalog?page=1&sort=name"),
    inventoryUrlIdentity("https://example.com/catalog?page=25&sort=price"),
    "query value variants share one path-template identity",
  );
});

test("redacts redirect query values while retaining the public shape", () => {
  assert.equal(
    redactRedirectUrl(
      "https://accounts.example/oauth?client_id=public-client&state=secret&scope=email",
    ),
    "https://accounts.example/oauth?client_id={value}&scope={value}&state={value}",
  );
});

test("extracts page links, actions, canonicals, alternates, JSON-LD, refreshes, and framework manifests without loops", () => {
  const html = `
    <html><head>
      <title>Example pricing</title>
      <link rel="canonical" href="/pricing">
      <link rel="alternate" hreflang="fr" href="/fr/pricing">
      <meta http-equiv="refresh" content="0; url=/new-pricing">
      <script src="/_next/static/build/_buildManifest.js"></script>
      <script type="application/ld+json">{"url":"/pricing","sameAs":["/about"]}</script>
    </head><body>
      <a href="/pricing">Pricing</a><a href="/pricing#again">Duplicate</a>
      <form action="/contact"><button>Contact</button></form>
    </body></html>
  `;
  const result = extractPageEvidence(html, "https://example.com/", [
    "example.com",
  ]);
  assert.equal(result.title, "Example pricing");
  assert.equal(result.canonicalUrl, "https://example.com/pricing");
  assert.deepEqual(
    [...new Set(result.discoveries.map((item) => item.url))].sort(),
    [
      "https://example.com/_next/static/build/_buildManifest.js",
      "https://example.com/about",
      "https://example.com/contact",
      "https://example.com/fr/pricing",
      "https://example.com/new-pricing",
      "https://example.com/pricing",
    ],
  );
  assert.equal(
    result.discoveries.filter(
      (item) => item.url === "https://example.com/pricing",
    ).length,
    3,
    "the same URL can retain distinct canonical and link provenance without an infinite frontier loop",
  );
});

test("recurses sitemap indexes and bounds a single oversized document", () => {
  const index = parseSitemapDocument(`
    <sitemapindex>
      <sitemap><loc>https://example.com/posts.xml</loc></sitemap>
      <sitemap><loc>https://example.com/pages.xml</loc></sitemap>
    </sitemapindex>
  `);
  assert.deepEqual(index.pageUrls, []);
  assert.deepEqual(index.sitemapUrls, [
    "https://example.com/posts.xml",
    "https://example.com/pages.xml",
  ]);

  const huge = `<urlset>${Array.from(
    { length: 5_020 },
    (_, indexValue) => `<url><loc>https://example.com/${indexValue}</loc></url>`,
  ).join("")}</urlset>`;
  assert.equal(parseSitemapDocument(huge).pageUrls.length, 5_000);
});

test("selects the specific robots group, applies longest-match allow rules, and retains sitemaps", () => {
  const parsed = parseRobotsDocument(`
    User-agent: *
    Disallow: /private/
    Allow: /private/public/
    Sitemap: https://example.com/sitemap-index.xml

    User-agent: SenderStackBot
    Disallow: /bot-private/
    Allow: /bot-private/public/
  `);
  assert.deepEqual(parsed.sitemaps, ["https://example.com/sitemap-index.xml"]);
  assert.equal(isAllowedByRobots("https://example.com/private/item", parsed.rules), true);
  assert.equal(isAllowedByRobots("https://example.com/bot-private/item", parsed.rules), false);
  assert.equal(
    isAllowedByRobots("https://example.com/bot-private/public/item", parsed.rules),
    true,
  );
});

test("extracts concrete and dynamic framework routes without treating static assets as pages", () => {
  const routes = extractManifestRoutes(
    `self.__BUILD_MANIFEST={sortedPages:["/","/pricing","/blog/[slug]","/api/private","/styles.css"]}`,
    "https://example.com/_next/static/build/_buildManifest.js",
    ["example.com"],
  );
  assert.deepEqual(
    routes.map((item) => [new URL(item.url).pathname, item.kind]),
    [
      ["/", "page"],
      ["/pricing", "page"],
      ["/blog/[slug]", "route-pattern"],
    ],
  );
});

test("discovers machine-readable resources and inline routes from page metadata", () => {
  const result = extractPageEvidence(`
    <html><head>
      <base href="https://example.com/products/">
      <link rel="next" href="page/2">
      <link rel="manifest" href="/site.webmanifest">
      <link rel="alternate" type="application/rss+xml" href="/feed.xml">
      <link rel="sitemap" href="/pages.xml">
      <link rel="modulepreload" href="/assets/chunk.mjs">
      <script src="/assets/app.js"></script>
      <script>const route = { path: "/from-inline-script" };</script>
    </head></html>
  `, "https://example.com/", ["example.com"]);
  const evidence = new Map(
    result.discoveries.map((item) => [`${item.source}:${item.kind}`, item.url]),
  );
  assert.equal(evidence.get("pagination:page"), "https://example.com/products/page/2");
  assert.equal(evidence.get("web-app-manifest:manifest"), "https://example.com/site.webmanifest");
  assert.equal(evidence.get("feed:feed"), "https://example.com/feed.xml");
  assert.equal(evidence.get("html-sitemap:sitemap"), "https://example.com/pages.xml");
  assert.equal(evidence.get("javascript-bundle:javascript"), "https://example.com/assets/app.js");
  assert.equal(evidence.get("javascript-route:page"), "https://example.com/from-inline-script");
});

test("discovers routes, imports, service workers, source maps, and API-like paths from JavaScript", () => {
  const discoveries = extractJavaScriptEvidence(`
    const routes = [{ path: "pricing" }, { route: "/teams/:teamId" }];
    const endpoint = "/api/v1/accounts/{accountId}";
    import("./chunks/lazy.js");
    navigator.serviceWorker.register("/service-worker.js");
    //# sourceMappingURL=app.js.map
  `, "https://example.com/assets/app.js", ["example.com"]);
  const byUrl = new Map(discoveries.map((item) => [item.url, item]));
  assert.equal(byUrl.get("https://example.com/pricing")?.kind, "page");
  assert.equal(byUrl.get("https://example.com/teams/:teamId")?.kind, "route-pattern");
  assert.equal(byUrl.has("https://example.com/api/v1/accounts/%7BaccountId%7D"), false);
  assert.equal(byUrl.get("https://example.com/assets/chunks/lazy.js")?.kind, "javascript");
  assert.equal(byUrl.get("https://example.com/service-worker.js")?.source, "service-worker");
  assert.equal(byUrl.get("https://example.com/assets/app.js.map")?.kind, "source-map");
});

test("extracts public source-map routes without recursively queuing its source files", () => {
  const discoveries = extractSourceMapEvidence(JSON.stringify({
    sources: ["src/routes.ts"],
    sourcesContent: [
      `export const routes = [{ path: "/from-source-map" }, { path: "/org/[orgId]" }]; import("./private.js");`,
    ],
    version: 3,
  }), "https://example.com/assets/app.js.map", ["example.com"]);
  assert.deepEqual(
    discoveries.map((item) => [new URL(item.url).pathname, item.kind, item.source]),
    [
      ["/from-source-map", "page", "source-map"],
      ["/org/[orgId]", "route-pattern", "source-map"],
    ],
  );
});

test("extracts root-relative framework routes and scripts from structured manifests", () => {
  const discoveries = extractStructuredDocumentEvidence(JSON.stringify({
    routes: [
      { pagePath: "pricing" },
      { matchPath: "/blog/:slug" },
    ],
    serviceworker: "/assets/sw.js",
    start_url: "/app",
  }), "https://example.com/assets/manifest.json", ["example.com"]);
  const byPath = new Map(discoveries.map((item) => [new URL(item.url).pathname, item]));
  assert.equal(byPath.get("/pricing")?.kind, "page");
  assert.equal(byPath.get("/blog/:slug")?.kind, "route-pattern");
  assert.equal(byPath.get("/assets/sw.js")?.kind, "javascript");
  assert.equal(byPath.get("/app")?.kind, "page");
});

test("extracts same-site pages from RSS, Atom, and JSON feeds", () => {
  const xml = extractFeedEvidence(`
    <rss><channel>
      <item><link>https://example.com/posts/one</link></item>
      <entry><link href="/posts/two" /></entry>
      <item><guid>https://outside.example/posts/no</guid></item>
    </channel></rss>
  `, "https://example.com/feed.xml", ["example.com"]);
  const json = extractFeedEvidence(JSON.stringify({
    home_page_url: "https://example.com/",
    items: [{ url: "https://example.com/posts/three" }],
  }), "https://example.com/feed.json", ["example.com"]);
  assert.deepEqual(
    [...xml, ...json].map((item) => item.url),
    [
      "https://example.com/posts/two",
      "https://example.com/posts/one",
      "https://example.com/",
      "https://example.com/posts/three",
    ],
  );
});

test("uses only exact bounded Wayback and Common Crawl index endpoints", () => {
  const wayback = new URL(buildWaybackCdxUrl("example.com"));
  assert.equal(wayback.hostname, "web.archive.org");
  assert.equal(wayback.searchParams.get("limit"), "500");
  assert.equal(wayback.searchParams.get("url"), "example.com/*");
  assert.equal(
    normalizeArchiveResourceUrl("https://index.commoncrawl.org/collinfo.json"),
    "https://index.commoncrawl.org/collinfo.json",
  );
  assert.equal(normalizeArchiveResourceUrl("https://index.commoncrawl.org/other"), null);
  assert.equal(normalizeArchiveResourceUrl("https://example.com/collinfo.json"), null);

  const latest = latestCommonCrawlIndexUrl(JSON.stringify([
    { "cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-30-index" },
  ]));
  assert.equal(latest, "https://index.commoncrawl.org/CC-MAIN-2026-30-index");
  const query = latest ? new URL(commonCrawlIndexQueryUrl(latest, "example.com") ?? "") : null;
  assert.equal(query?.searchParams.get("limit"), "500");
  assert.equal(query?.searchParams.get("url"), "example.com/*");
});

test("parses, bounds, deduplicates, and dates archive URL evidence", () => {
  const wayback = parseWaybackCdx(JSON.stringify([
    ["original", "timestamp", "statuscode"],
    ["http://example.com/old", "20200102030405", "200"],
    ["https://example.com/old", "20230203040506", "200"],
    ["https://outside.example/no", "20230203040506", "200"],
    ["https://example.com/bad-date", "20230231040506", "200"],
  ]), "example.com", ["example.com"]);
  assert.equal(wayback.length, 2);
  const old = wayback.find((item) => new URL(item.url).pathname === "/old");
  assert.equal(old?.firstSeenAt, Date.UTC(2020, 0, 2, 3, 4, 5));
  assert.equal(old?.lastSeenAt, Date.UTC(2023, 1, 3, 4, 5, 6));
  assert.equal(
    wayback.find((item) => new URL(item.url).pathname === "/bad-date")?.firstSeenAt,
    null,
  );

  const commonCrawl = parseCommonCrawlIndex([
    JSON.stringify({ status: "200", timestamp: "20260701010203", url: "https://example.com/archive" }),
    "not-json",
    JSON.stringify({ status: "200", timestamp: "20260702010203", url: "https://example.com/archive" }),
  ].join("\n"), "example.com", ["example.com"]);
  assert.equal(commonCrawl.length, 1);
  assert.equal(commonCrawl[0]?.firstSeenAt, Date.UTC(2026, 6, 1, 1, 2, 3));
  assert.equal(commonCrawl[0]?.lastSeenAt, Date.UTC(2026, 6, 2, 1, 2, 3));
});

test("missing robots rules allow public discovery to continue", () => {
  assert.equal(isAllowedByRobots("https://example.com/anything", []), true);
});

test("detects branded HTTP 200 not-found templates without flagging a distinct real page", async () => {
  const missing = `
    <html><head><title>Page not found</title></head>
    <body>Sorry, senderstack-not-found-1234.html does not exist.</body></html>
  `;
  const baseline = await buildSoft404Baseline(missing, 200);
  assert.equal(
    await resemblesSoft404(
      missing.replace("1234", "abcd"),
      "Page not found",
      baseline,
    ),
    true,
  );
  assert.equal(
    await resemblesSoft404(
      "<html><head><title>Pricing</title></head><body>Plans for every team.</body></html>",
      "Pricing",
      baseline,
    ),
    false,
  );
});

test("records a bounded public redirect chain and final URL", async () => {
  const responses = new Map<string, Response>([
    [
      "https://example.com/old",
      new Response(null, { headers: { location: "/new" }, status: 301 }),
    ],
    [
      "https://example.com/new",
      new Response("<title>New page</title>", { status: 200 }),
    ],
  ]);
  const result = await safeFetchPublic("https://example.com/old", {
    fetcher: (async (input) => {
      const response = responses.get(String(input));
      if (!response) throw new Error("Unexpected URL");
      return response.clone();
    }) as typeof fetch,
    resolveAddresses: async () => ["93.184.216.34"],
  });
  assert.deepEqual(result.redirects, ["https://example.com/new"]);
  assert.equal(result.finalUrl, "https://example.com/new");
  assert.equal(result.statusCode, 200);
});
