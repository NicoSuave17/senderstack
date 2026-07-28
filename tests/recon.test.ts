import assert from "node:assert/strict";
import test from "node:test";
import { DnsClient } from "../lib/recon/dns";
import { detectChanges } from "../lib/recon/changes";
import { parseDkimFinding } from "../lib/recon/parsers";
import { CNAME_SUBDOMAINS, assembleReconResult, runReconStage } from "../lib/recon/stages";
import {
  RECON_STAGE_IDS,
  type DnsRecordType,
  type ReconResult,
  type ReconStageResult,
} from "../lib/recon/types";
import { analyzeWebsiteHtml, scanWebsite } from "../lib/web/scanner";

const TYPE_CODES: Record<DnsRecordType, number> = {
  A: 1,
  AAAA: 28,
  CAA: 257,
  CNAME: 5,
  DNSKEY: 48,
  DS: 43,
  HTTPS: 65,
  MX: 15,
  NAPTR: 35,
  NSEC: 47,
  NSEC3: 50,
  NS: 2,
  PTR: 12,
  SOA: 6,
  SRV: 33,
  SVCB: 64,
  TLSA: 52,
  TXT: 16,
};

test("runs every reconnaissance stage and assembles a comprehensive report", async () => {
  const fetcher = createDnsFetcher({
    "A:acme.test": ["104.16.1.10"],
    "MX:acme.test": ["0 acme-test.mail.protection.outlook.com."],
    "TXT:acme.test": [
      "v=spf1 include:_spf.google.com ~all",
      "google-site-verification=abc123",
      "atlassian-domain-verification=xyz789",
    ],
    "NS:acme.test": ["alice.ns.cloudflare.com."],
    "CAA:acme.test": ['0 issue "letsencrypt.org"'],
    "DNSKEY:acme.test": ["257 3 13 mock-dnskey"],
    "DS:acme.test": ["12345 13 2 mock-digest"],
    "TXT:_spf.google.com": ["v=spf1 ip4:192.0.2.0/24 -all"],
    "TXT:_dmarc.acme.test": [
      "v=DMARC1; p=reject; sp=quarantine; pct=100; adkim=s; aspf=s",
    ],
    "TXT:_mta-sts.acme.test": ["v=STSv1; id=20260726"],
    "TXT:_smtp._tls.acme.test": [
      "v=TLSRPTv1; rua=mailto:tls@example.com",
    ],
    "TXT:default._bimi.acme.test": [
      "v=BIMI1; l=https://assets.example.com/logo.svg",
    ],
    "TXT:selector1._domainkey.acme.test": [
      `v=DKIM1; k=rsa; h=sha256; p=${"A".repeat(344)}`,
    ],
    "SRV:_autodiscover._tcp.acme.test": [
      "0 0 443 autodiscover.outlook.com.",
    ],
    "CNAME:support.acme.test": ["acme.zendesk.com."],
    "A:dev.acme.test": ["198.51.100.30"],
  });

  const stages: Partial<Record<(typeof RECON_STAGE_IDS)[number], ReconStageResult>> =
    {};
  for (const stage of RECON_STAGE_IDS) {
    stages[stage] = await runReconStage("acme.test", stage, {
      fetcher,
      historyLoader: async () => ({
        passiveDns: [
          {
            currentlyPresent: false,
            firstSeen: "2026-07-01T00:00:00.000Z",
            hostname: "old.acme.test",
            lastSeen: "2026-07-02T00:00:00.000Z",
            recordType: "A",
            sources: ["foundation"],
            ttl: 300,
            value: "192.0.2.10",
          },
        ],
        relatedDomains: [
          {
            analyticsId: "G-ABC123",
            analyticsType: "Google Analytics 4",
            confidence: "indicative",
            domain: "acme-brand.test",
            explanation:
              "This saved domain published the same analytics identifier.",
            firstSeen: "2026-07-01T00:00:00.000Z",
            lastSeen: "2026-07-02T00:00:00.000Z",
          },
        ],
        subdomainHistory: [
          {
            currentlyPresent: false,
            firstSeen: "2026-07-01T00:00:00.000Z",
            hostname: "old.acme.test",
            lastSeen: "2026-07-02T00:00:00.000Z",
            rootDomain: "acme.test",
            sources: ["passive-dns"],
          },
        ],
        technologyHistory: [
          {
            active: false,
            evidence: [],
            firstSeen: "2026-07-01T00:00:00.000Z",
            lastSeen: "2026-07-02T00:00:00.000Z",
            source: "customer-scan",
            technologyId: "legacy-tool",
            technologyName: "Legacy Tool",
          },
        ],
      }),
      priorStageResults: stages,
      publicFetcher: createPublicFixtureFetcher(),
      resolveAddresses: async () => ["93.184.216.34"],
      useSharedCache: false,
      websiteOptions: {
        fetcher: createWebsiteFetcher(`
          <!doctype html>
          <html>
            <head>
              <title>Acme Store</title>
              <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
              <script>fbq('init', '123');</script>
            </head>
            <body class="woocommerce">
              <iframe src="https://www.youtube.com/embed/demo"></iframe>
            </body>
          </html>
        `),
        resolveAddresses: async () => ["93.184.216.34"],
      },
    });
  }

  const report = assembleReconResult("acme.test", stages);
  assert.equal(report.schemaVersion, 7);
  assert.equal(
    report.coverage.completedStages.length,
    RECON_STAGE_IDS.length,
  );
  assert.equal(report.coverage.subdomainsProbed, CNAME_SUBDOMAINS.length);
  assert.equal(report.mailSecurity.dmarc.policy, "reject");
  assert.equal(report.mailSecurity.dmarc.security, "strict");
  assert.equal(report.mailSecurity.dkim[0]?.provider, "Microsoft 365");
  assert.equal(report.dnssec.status, "validated");
  assert.equal(report.spfPosture.allPolicy, "softfail");
  assert.deepEqual(
    [
      "atlassian",
      "cloudflare",
      "google-search-console",
      "google-workspace",
      "lets-encrypt",
      "klaviyo",
      "meta-pixel",
      "microsoft-365",
      "woocommerce",
      "youtube",
      "zendesk",
    ].filter((id) => !report.technologies.some((tool) => tool.id === id)),
    [],
  );
  assert.ok(report.lookupCount > 100);
  assert.equal(report.website?.status, "scanned");
  assert.equal(report.website?.pageTitle, "Acme Store");
  assert.ok(
    report.publicIntelligence.subdomains.some(
      (host) => host.hostname === "dev.acme.test",
    ),
  );
  assert.equal(report.publicIntelligence.whois?.registrar, "Example Registrar");
  assert.ok(report.securityPosture.overall.score >= 0);
  assert.ok(report.coverage.dnsBruteLabelsAttempted >= 500);
  assert.equal(report.publicIntelligence.passiveDns?.[0]?.currentlyPresent, false);
  assert.equal(
    report.publicIntelligence.relatedDomains?.[0]?.domain,
    "acme-brand.test",
  );
  assert.equal(
    report.publicIntelligence.technologyHistory?.[0]?.active,
    false,
  );
});

test("does not turn arbitrary vendor-like TXT strings into detections", async () => {
  const stage = await runReconStage("safe.test", "foundation", {
    fetcher: createDnsFetcher({
      "TXT:safe.test": [
        "airfrance-verification=made-up",
        "mailhog-verification=also-made-up",
      ],
    }),
    useSharedCache: false,
  });

  assert.deepEqual(stage.technologies, []);
});

test("keeps valid DNS answers when the shared cache is denied", async () => {
  const originalCaches = Object.getOwnPropertyDescriptor(globalThis, "caches");
  Object.defineProperty(globalThis, "caches", {
    configurable: true,
    value: {
      get default() {
        throw new Error("This Worker is not permitted to access the default cache.");
      },
    },
  });

  try {
    const client = new DnsClient({
      fetcher: createDnsFetcher({
        "MX:acme.test": ["0 acme-test.mail.protection.outlook.com."],
      }),
      useSharedCache: true,
    });
    const result = await client.queryOptional("acme.test", "MX");

    assert.equal(result.records[0]?.data, "0 acme-test.mail.protection.outlook.com");
    assert.deepEqual(client.observations, [result]);
    assert.deepEqual([...client.warnings], []);
  } finally {
    if (originalCaches) {
      Object.defineProperty(globalThis, "caches", originalCaches);
    } else {
      Reflect.deleteProperty(globalThis, "caches");
    }
  }
});

test("keeps negative-response authority records separate from query answers", async () => {
  const client = new DnsClient({
    fetcher: (async () =>
      Response.json({
        AD: false,
        Authority: [
          {
            TTL: 1800,
            data: "ns1.example.test. hostmaster.example.test. 1 2 3 4 5",
            name: "example.test.",
            type: TYPE_CODES.SOA,
          },
        ],
        Status: 0,
      })) as typeof fetch,
    useSharedCache: false,
  });

  const result = await client.queryOptional(
    "missing._domainkey.example.test",
    "TXT",
  );

  assert.deepEqual(result.records, []);
  assert.equal(result.authorityRecords[0]?.type, "SOA");
});

test("detects pixels and technologies across the supplied HTML layers", () => {
  const result = analyzeWebsiteHtml(
    `
      <!doctype html>
      <html>
        <head>
          <meta name="generator" content="WordPress 6.8">
          <script src="https://www.googletagmanager.com/gtag/js?id=G-ABC123"></script>
          <script src="https://js.stripe.com/v3/"></script>
          <script>
            window.dataLayer = window.dataLayer || [];
            gtag('config', 'G-ABC123');
            twq('init', 'xyz');
          </script>
        </head>
        <body>
          <img src="https://connect.facebook.net/pixel.gif" alt="">
          <iframe src="https://player.vimeo.com/video/123"></iframe>
          <div class="shopify-section"></div>
        </body>
      </html>
    `,
    "https://store.example.com/",
    new Headers({ server: "cloudflare" }),
  );

  const ids = result.technologies.map((technology) => technology.id);
  for (const expected of [
    "cloudflare",
    "google-analytics-4",
    "meta-pixel",
    "shopify",
    "stripe",
    "vimeo",
    "wordpress",
    "x-pixel",
  ]) {
    assert.ok(ids.includes(expected), `expected ${expected}`);
  }
  assert.equal(result.report.scriptSourceCount, 2);
  assert.equal(result.report.inlineScriptCount, 1);
  assert.equal(result.report.embeddedResourceCount, 2);
  assert.ok(
    result.technologies.every(
      (technology) => technology.evidence.length <= 15,
    ),
  );
});

test("does not trust lookalike external resource hostnames", () => {
  const result = analyzeWebsiteHtml(`
    <html>
      <head>
        <script src="https://static.klaviyo.com.attacker.test/loader"></script>
      </head>
      <body>
        <iframe src="https://player.vimeo.com.attacker.test/video/123"></iframe>
      </body>
    </html>
  `);

  assert.equal(
    result.technologies.some(
      (technology) =>
        technology.id === "klaviyo" || technology.id === "vimeo",
    ),
    false,
  );
});

test("uses structured generator metadata instead of unrelated page words", () => {
  const result = analyzeWebsiteHtml(`
    <html>
      <head>
        <meta name="generator" content="Astro v6.4.8">
      </head>
      <body>
        <button class="btn btn--ghost">Dismiss</button>
      </body>
    </html>
  `);
  const ids = result.technologies.map((technology) => technology.id);

  assert.ok(ids.includes("astro"));
  assert.equal(ids.includes("ghost"), false);
  assert.equal(
    result.technologies.find((technology) => technology.id === "astro")
      ?.evidence[0]?.signal,
    "metadata",
  );
});

test("detects exact consent, component, and CSS package resources", () => {
  const result = analyzeWebsiteHtml(`
    <html>
      <head>
        <script src="https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/@splidejs/splide-extension-auto-scroll/dist/js/splide-extension-auto-scroll.min.js"></script>
        <link rel="stylesheet" href="/assets/tailwind.css">
      </head>
    </html>
  `);
  const ids = result.technologies.map((technology) => technology.id);

  for (const expected of ["onetrust", "splide", "tailwind-css"]) {
    assert.ok(ids.includes(expected), `expected ${expected}`);
  }
});

test("rejects provider endpoint lookalikes in shared registry rules", () => {
  const result = analyzeWebsiteHtml(`
    <html>
      <head>
        <script src="https://us.i.posthog.com.attacker.test/sdk.js"></script>
        <script src="https://client.crisp.chat.attacker.test/l.js"></script>
      </head>
    </html>
  `);
  const ids = result.technologies.map((technology) => technology.id);

  assert.equal(ids.includes("posthog"), false);
  assert.equal(ids.includes("crisp"), false);
});

test("blocks website targets that resolve to private or reserved addresses", async () => {
  for (const address of [
    "127.0.0.1",
    "::1",
    "::ffff:127.0.0.1",
    "fc00::1",
    "fe80::1",
    "2001:db8::1",
  ]) {
    let fetched = false;
    const outcome = await scanWebsite("internal.test", {
      fetcher: (async () => {
        fetched = true;
        return new Response("<html></html>");
      }) as typeof fetch,
      resolveAddresses: async () => [address],
    });

    assert.equal(fetched, false, `did not fetch ${address}`);
    assert.equal(outcome.report.status, "blocked");
    assert.match(outcome.report.error ?? "", /private, local, or reserved/i);
  }
});

test("follows bounded public HTTPS redirects and scans the final HTML", async () => {
  const fetcher = (async (input: URL | RequestInfo) => {
    const url = new URL(input instanceof URL ? input : input.toString());
    if (url.hostname === "acme.test") {
      return new Response(null, {
        headers: { location: "https://www.acme.test/home" },
        status: 302,
      });
    }
    return new Response(
      '<html><head><title>Acme</title><script src="https://client.crisp.chat/l.js"></script></head></html>',
      { headers: { "content-type": "text/html" }, status: 200 },
    );
  }) as typeof fetch;

  const outcome = await scanWebsite("acme.test", {
    fetcher,
    resolveAddresses: async () => ["93.184.216.34"],
  });

  assert.equal(outcome.report.status, "scanned");
  assert.equal(outcome.report.finalUrl, "https://www.acme.test/home");
  assert.deepEqual(outcome.report.redirects, ["https://www.acme.test/home"]);
  assert.ok(outcome.technologies.some((technology) => technology.id === "crisp"));
});

test("recognizes an empty DKIM public key as revoked, not active", () => {
  const finding = parseDkimFinding(
    "selector1",
    "selector1._domainkey.example.com",
    ["v=DKIM1; p="],
  );
  assert.equal(finding?.revoked, true);
  assert.equal(finding?.publicKey, null);
  assert.equal(finding?.keyLength, null);
});

test("skips change comparison for legacy saved results without recon fields", () => {
  const legacy = {
    checkedDomain: "acme.test",
    status: "healthy",
  } as unknown as ReconResult;
  const current = {
    checkedDomain: "acme.test",
    schemaVersion: 4,
  } as ReconResult;

  assert.deepEqual(detectChanges(legacy, current), []);
});

test("marks removals as incomparable when their source was unavailable", () => {
  const previous = {
    checkedAt: "2026-07-26T00:00:00.000Z",
    publicIntelligence: {
      subdomains: [
        {
          addresses: [],
          cname: null,
          firstSeen: null,
          hostname: "archive.acme.test",
          lastSeen: null,
          sensitive: false,
          source: "ct",
        },
      ],
    },
    records: { foundation: [] },
    schemaVersion: 6,
    securityPosture: {
      overall: { grade: "B", score: 80 },
    },
    technologies: [],
  } as unknown as ReconResult;
  const current = {
    checkedAt: "2026-07-27T00:00:00.000Z",
    publicIntelligence: { subdomains: [] },
    records: { foundation: [] },
    schemaVersion: 6,
    securityPosture: {
      overall: { grade: "B", score: 80 },
    },
    technologies: [],
    warnings: ["Certificate Transparency request timed out."],
  } as unknown as ReconResult;

  const changes = detectChanges(previous, current);
  assert.equal(changes[0]?.state, "comparison_withheld");
  assert.match(changes[0]?.description ?? "", /could not be compared reliably/i);
});

function createDnsFetcher(
  records: Record<string, string[]>,
): typeof fetch {
  return (async (input: URL | RequestInfo) => {
    const url = new URL(input instanceof URL ? input : input.toString());
    const name = (url.searchParams.get("name") ?? "").toLowerCase();
    const type = (url.searchParams.get("type") ?? "A") as DnsRecordType;
    const values = records[`${type}:${name}`];
    if (!values) {
      return Response.json({ AD: false, Status: 3 });
    }

    return Response.json({
      AD: type === "DNSKEY" || type === "DS",
      Answer: values.map((value) => ({
        TTL: 300,
        data: type === "TXT" ? JSON.stringify(value) : value,
        name: `${name}.`,
        type: TYPE_CODES[type],
      })),
      Status: 0,
    });
  }) as typeof fetch;
}

function createWebsiteFetcher(html: string): typeof fetch {
  return (async () =>
    new Response(html, {
      headers: { "content-type": "text/html; charset=utf-8" },
      status: 200,
    })) as typeof fetch;
}

function createPublicFixtureFetcher(): typeof fetch {
  return (async (input: URL | RequestInfo, init?: RequestInit) => {
    const url = new URL(input instanceof URL ? input : input.toString());
    if (url.hostname === "crt.sh") {
      return Response.json([
        {
          common_name: "www.acme.test",
          entry_timestamp: "2025-01-01T00:00:00Z",
          name_value: "www.acme.test\ndev.acme.test",
        },
      ]);
    }
    if (
      url.hostname === "stat.ripe.net" &&
      url.pathname.includes("network-info")
    ) {
      return Response.json({
        data: { asns: ["64500"], prefix: "198.51.100.0/24" },
      });
    }
    if (url.hostname === "rdap.org" && url.pathname.startsWith("/ip/")) {
      return Response.json({ handle: "TEST-NET", name: "Acme Network" });
    }
    if (url.hostname === "rdap.org" && url.pathname.startsWith("/domain/")) {
      return Response.json({
        entities: [
          {
            roles: ["registrar"],
            vcardArray: [
              "vcard",
              [["fn", {}, "text", "Example Registrar"]],
            ],
          },
        ],
        events: [
          {
            eventAction: "registration",
            eventDate: "2020-01-01T00:00:00Z",
          },
          {
            eventAction: "expiration",
            eventDate: "2030-01-01T00:00:00Z",
          },
        ],
        nameservers: [{ ldhName: "alice.ns.cloudflare.com" }],
      });
    }
    if (url.hostname === "hstspreload.org") {
      return Response.json({ status: "preloaded" });
    }
    if (url.hostname === "api.ssllabs.com") {
      return Response.json({
        endpoints: [
          {
            details: {
              cert: {
                altNames: ["acme.test", "www.acme.test"],
                issuerSubject: "CN=Example CA",
                notAfter: Date.UTC(2030, 0, 1),
                subject: "CN=acme.test",
              },
            },
            grade: "A",
          },
        ],
      });
    }
    if (url.hostname === "web.archive.org") {
      return Response.json([
        ["original", "timestamp", "statuscode"],
        ["https://acme.test/admin", "20240101000000", "200"],
      ]);
    }
    if (
      url.hostname === "registry.npmjs.org" ||
      url.hostname === "pypi.org" ||
      url.hostname === "rubygems.org" ||
      url.hostname === "hub.docker.com" ||
      url.hostname === "search.maven.org"
    ) {
      return Response.json({ error: "not associated" }, { status: 404 });
    }
    if (url.hostname === "services.nvd.nist.gov") {
      return Response.json({ vulnerabilities: [] });
    }
    if (url.pathname === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /admin\n", {
        headers: { "content-type": "text/plain" },
      });
    }
    if (url.pathname === "/sitemap.xml") {
      return new Response(
        "<urlset><url><loc>https://acme.test/about</loc></url></urlset>",
        { headers: { "content-type": "application/xml" } },
      );
    }
    if (url.pathname === "/favicon.ico") {
      return new Response(new Uint8Array([0, 1, 2, 3]), {
        headers: { "content-type": "image/x-icon" },
      });
    }
    if (url.pathname === "/.well-known/security.txt") {
      return new Response(init?.method === "HEAD" ? null : "Contact: mailto:security@acme.test", {
        headers: {
          "content-length": "40",
          "content-type": "text/plain",
          etag: '"security"',
        },
        status: 200,
      });
    }
    if (url.pathname.startsWith("/senderstack-not-found-")) {
      return new Response(null, {
        headers: {
          "content-length": "9",
          "content-type": "text/html",
          etag: '"missing"',
        },
        status: 404,
      });
    }
    if (init?.method === "HEAD" && url.pathname !== "/") {
      return new Response(null, {
        headers: {
          "content-length": "9",
          "content-type": "text/html",
          etag: '"missing"',
        },
        status: 404,
      });
    }
    return new Response(
      `<!doctype html><html lang="en"><head>
        <meta name="description" content="Acme">
        <link rel="alternate" hreflang="en-CA" href="https://acme.test/ca">
        <script src="https://acme.test/app.js"></script>
      </head><body></body></html>`,
      {
        headers: {
          "content-security-policy": "default-src 'self'",
          "content-type": "text/html",
          "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
          "x-content-type-options": "nosniff",
          "x-frame-options": "DENY",
        },
      },
    );
  }) as typeof fetch;
}
