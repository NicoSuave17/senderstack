import assert from "node:assert/strict";
import test from "node:test";
import {
  extractManifestRoutes,
  extractPageEvidence,
  inventoryUrlIdentity,
  isAllowedByRobots,
  normalizeInventoryUrl,
  parseRobotsDocument,
  parseSitemapDocument,
  redactRedirectUrl,
} from "../lib/url-inventory/discovery";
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
