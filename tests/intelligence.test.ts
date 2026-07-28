import assert from "node:assert/strict";
import test from "node:test";
import {
  extractJavaScriptImports,
  runPublicIntelligenceStage,
  selectRepresentativePageUrls,
} from "../lib/recon/intelligence";
import type {
  DnsQueryResult,
  DnsRecordType,
  ReconStageResult,
} from "../lib/recon/types";
import { DNS_BRUTE_LABELS } from "../lib/recon/wordlist";
import { safeFetchPublic } from "../lib/web/safe-fetch";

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

test("discovers CT hostnames, rejects suffix lookalikes, and emits auditable evidence", async () => {
  const outcome = await runPublicIntelligenceStage("acme.test", "ct", {
    fetcher: createDnsFetcher({
      "A:dev.acme.test": ["203.0.114.10"],
    }),
    priorStageResults: {},
    publicFetcher: (async () =>
      Response.json([
        {
          common_name: "dev.acme.test",
          entry_timestamp: "2025-01-01T00:00:00Z",
          name_value:
            "dev.acme.test\ndev.acme.test.attacker.example\nnotacme.test",
        },
      ])) as typeof fetch,
    resolveAddresses: async () => ["93.184.216.34"],
    useSharedCache: false,
  });

  assert.deepEqual(
    outcome.intelligence.subdomains?.map((host) => host.hostname),
    ["dev.acme.test"],
  );
  const finding = outcome.technologies.find((item) =>
    item.id.startsWith("sensitive-host-"),
  );
  assert.ok(finding);
  assert.equal(finding.evidence[0]?.signal, "ct");
  assert.equal(finding.evidence[0]?.recordType, "API");
  assert.equal(finding.evidence[0]?.query, "crt.sh certificate names");
  assert.equal(finding.evidence[0]?.value, "dev.acme.test");
  assert.equal(finding.evidence[0]?.confidence, "strong");
});

test("captures uncatalogued DNS fingerprints for learning without inventing a provider", async () => {
  const foundation: ReconStageResult = {
    dkim: [],
    domain: "acme.test",
    foundation: [
      {
        authenticatedData: false,
        authorityRecords: [],
        name: "acme.test",
        records: [
          {
            data: "tenant.unknown-provider.example",
            name: "acme.test",
            ttl: 300,
            type: "CNAME",
          },
        ],
        responseCode: 0,
        type: "CNAME",
      },
      {
        authenticatedData: false,
        authorityRecords: [],
        name: "gtme.business",
        records: [
          {
            data: "openai-domain-verification=public-token",
            name: "gtme.business",
            ttl: 300,
            type: "TXT",
          },
        ],
        responseCode: 0,
        type: "TXT",
      },
    ],
    lookupCount: 1,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "foundation",
    technologies: [],
    warnings: [],
    website: null,
  };
  const outcome = await runPublicIntelligenceStage("acme.test", "learning", {
    priorStageResults: { foundation },
  });

  assert.deepEqual(outcome.technologies, []);
  assert.deepEqual(outcome.intelligence.unknownFingerprints, [
    {
      fingerprintType: "cname-suffix",
      sample: "tenant.unknown-provider.example",
      value: "tenant.unknown-provider.example",
    },
  ]);
});

test("does not relearn built-in DNS providers or first-party script hosts", async () => {
  const foundation: ReconStageResult = {
    dkim: [],
    domain: "gtme.business",
    foundation: [
      {
        authenticatedData: false,
        authorityRecords: [],
        name: "gtme.business",
        records: [
          {
            data: "curitiba.ns.porkbun.com",
            name: "gtme.business",
            ttl: 300,
            type: "NS",
          },
        ],
        responseCode: 0,
        type: "NS",
      },
      {
        authenticatedData: false,
        authorityRecords: [],
        name: "gtme.business",
        records: [
          {
            data: "10 smtp.google.com",
            name: "gtme.business",
            ttl: 300,
            type: "MX",
          },
        ],
        responseCode: 0,
        type: "MX",
      },
      {
        authenticatedData: false,
        authorityRecords: [],
        name: "shop.gtme.business",
        records: [
          {
            data: "shops.myshopify.com",
            name: "shop.gtme.business",
            ttl: 300,
            type: "CNAME",
          },
        ],
        responseCode: 0,
        type: "CNAME",
      },
    ],
    lookupCount: 4,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "foundation",
    technologies: [],
    warnings: [],
    website: null,
  };
  const webDeep: ReconStageResult = {
    ...foundation,
    foundation: [],
    intelligence: {
      web: {
        analyticsIds: [],
        apiEndpoints: [],
        cookieNames: ["_cfuvid", "_merchant_essential"],
        faviconHash: null,
        headers: {},
        hreflangs: [],
        metadata: {},
        paths: [],
        robotsPaths: [],
        scriptSources: [
          "https://gtme.business/_astro/ConsentBanner.js",
          "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js",
        ],
        sitemapUrls: [],
      },
    },
    lookupCount: 0,
    stage: "web-deep",
  };

  const outcome = await runPublicIntelligenceStage(
    "gtme.business",
    "learning",
    {
      priorStageResults: { foundation, "web-deep": webDeep },
    },
  );

  assert.deepEqual(outcome.intelligence.unknownFingerprints, []);
});

test("extracts PostHog usage and other provider signals from fetched bundles", async () => {
  const scriptUrl = "https://app.example.test/assets/ConsentBanner.js";
  const importedUrl =
    "https://app.example.test/assets/chunks/vendor-observability.js";
  const prior: ReconStageResult = {
    dkim: [],
    domain: "example.test",
    foundation: [],
    intelligence: {
      web: {
        analyticsIds: [],
        apiEndpoints: [],
        cookieNames: [],
        faviconHash: null,
        headers: {},
        hreflangs: [],
        metadata: {},
        paths: [],
        robotsPaths: [],
        scriptSources: [scriptUrl],
        sitemapUrls: [],
      },
    },
    lookupCount: 0,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "web-deep",
    technologies: [],
    warnings: [],
    website: null,
  };
  const body = `
    const project = "phc_public_project_identifier";
    const ingestion = "https://us.i.posthog.com";
    const app = "https://us.posthog.com";
    const apiDocumentation = "/v3/api-docs";
    posthog.init(project, {
      api_host: ingestion,
      capture_pageview: true,
      capture_pageleave: true,
      autocapture: true,
      person_profiles: "identified_only",
      persistence: "localStorage+cookie"
    });
    const chat = "https://client.crisp.chat/l.js";
    Symbol.for("react.element");
  `;
  const outcome = await runPublicIntelligenceStage(
    "example.test",
    "js-analysis",
    {
      priorStageResults: { "web-deep": prior },
      publicFetcher: (async (input: URL | RequestInfo) => {
        const url = new URL(input instanceof URL ? input : input.toString());
        return new Response(
          url.toString() === scriptUrl
            ? `import "./chunks/vendor-observability.js";`
            : body,
          {
            headers: { "content-type": "application/javascript" },
            status: 200,
          },
        );
      }) as typeof fetch,
      resolveAddresses: async () => ["93.184.216.34"],
    },
  );
  const ids = outcome.technologies.map((technology) => technology.id);
  const postHog = outcome.technologies.find(
    (technology) => technology.id === "posthog",
  );

  for (const expected of ["crisp", "posthog", "react"]) {
    assert.ok(ids.includes(expected), `expected ${expected}`);
  }
  assert.equal(postHog?.evidence[0]?.details?.["Page views"], "Enabled");
  assert.equal(postHog?.evidence[0]?.details?.Autocapture, "Enabled");
  assert.equal(
    postHog?.evidence[0]?.details?.["Person profiles"],
    "identified_only",
  );
  assert.match(postHog?.evidence[0]?.value ?? "", /phc_\[redacted\]/);
  assert.equal(
    postHog?.evidence.some((item) =>
      item.value.includes("phc_public_project_identifier"),
    ),
    false,
  );
  assert.equal(outcome.intelligence.web?.jsAnalysis?.fetchedScriptCount, 2);
  assert.equal(outcome.intelligence.web?.jsAnalysis?.discoveredImportCount, 1);
  assert.deepEqual(outcome.intelligence.web?.jsAnalysis?.scannedUrls, [
    scriptUrl,
    importedUrl,
  ]);
  assert.equal(outcome.intelligence.web?.jsAnalysis?.truncated, false);
  assert.deepEqual(outcome.intelligence.web?.apiSchemaUrls, [
    "https://example.test/v3/api-docs",
  ]);
});

test("bounds JavaScript dependency traversal and reports incomplete coverage", async () => {
  const scriptUrl = "https://example.test/assets/main.js";
  const imports = Array.from(
    { length: 30 },
    (_, index) => `import "./chunks/chunk-${index}.js";`,
  ).join("\n");
  let requestCount = 0;
  const prior: ReconStageResult = {
    dkim: [],
    domain: "example.test",
    foundation: [],
    intelligence: {
      web: {
        analyticsIds: [],
        apiEndpoints: [],
        cookieNames: [],
        faviconHash: null,
        headers: {},
        hreflangs: [],
        metadata: {},
        paths: [],
        robotsPaths: [],
        scriptSources: [scriptUrl],
        sitemapUrls: [],
      },
    },
    lookupCount: 0,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "web-deep",
    technologies: [],
    warnings: [],
    website: null,
  };

  const outcome = await runPublicIntelligenceStage(
    "example.test",
    "js-analysis",
    {
      priorStageResults: { "web-deep": prior },
      publicFetcher: (async (input: URL | RequestInfo) => {
        requestCount += 1;
        const url = new URL(input instanceof URL ? input : input.toString());
        return new Response(url.toString() === scriptUrl ? imports : "export {};", {
          headers: { "content-type": "application/javascript" },
          status: 200,
        });
      }) as typeof fetch,
      resolveAddresses: async () => ["93.184.216.34"],
    },
  );

  const summary = outcome.intelligence.web?.jsAnalysis;
  assert.equal(requestCount, 16);
  assert.equal(summary?.attemptedScriptCount, 16);
  assert.equal(summary?.fetchedScriptCount, 16);
  assert.equal(summary?.discoveredImportCount, 30);
  assert.equal(summary?.resourceLimit, 16);
  assert.equal(summary?.truncated, true);
});

test("keeps combined DNS safety checks and JavaScript fetches within 48 subrequests", async () => {
  const scriptSources = Array.from(
    { length: 16 },
    (_, index) => `https://cdn-${index}.example.test/app.js`,
  );
  let dnsRequests = 0;
  let publicRequests = 0;
  const prior: ReconStageResult = {
    dkim: [],
    domain: "example.test",
    foundation: [],
    intelligence: {
      web: {
        analyticsIds: [],
        apiEndpoints: [],
        cookieNames: [],
        faviconHash: null,
        headers: {},
        hreflangs: [],
        metadata: {},
        paths: [],
        robotsPaths: [],
        scriptSources,
        sitemapUrls: [],
      },
    },
    lookupCount: 0,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "web-deep",
    technologies: [],
    warnings: [],
    website: null,
  };

  const outcome = await runPublicIntelligenceStage(
    "example.test",
    "js-analysis",
    {
      fetcher: (async (input: URL | RequestInfo) => {
        dnsRequests += 1;
        const url = new URL(input instanceof URL ? input : input.toString());
        const type = (url.searchParams.get("type") ?? "A") as DnsRecordType;
        return type === "A"
          ? Response.json({
              AD: false,
              Answer: [
                {
                  TTL: 300,
                  data: "93.184.216.34",
                  name: `${url.searchParams.get("name")}.`,
                  type: TYPE_CODES.A,
                },
              ],
              Status: 0,
            })
          : Response.json({ AD: false, Status: 0 });
      }) as typeof fetch,
      priorStageResults: { "web-deep": prior },
      publicFetcher: (async () => {
        publicRequests += 1;
        return new Response("export {};", {
          headers: { "content-type": "application/javascript" },
          status: 200,
        });
      }) as typeof fetch,
      useSharedCache: false,
    },
  );

  assert.equal(dnsRequests, 32);
  assert.equal(publicRequests, 16);
  assert.equal(dnsRequests + publicRequests, 48);
  assert.equal(outcome.intelligence.web?.jsAnalysis?.fetchedScriptCount, 16);
});

test("fetches confirmed public API documents with GET and parses their operations", async () => {
  const prior: ReconStageResult = {
    dkim: [],
    domain: "example.test",
    foundation: [],
    intelligence: {
      web: {
        analyticsIds: [],
        apiEndpoints: [],
        apiSchemaUrls: [],
        apiSurface: [],
        cookieNames: [],
        faviconHash: null,
        headers: {},
        hreflangs: [],
        metadata: {},
        paths: [
          {
            contentType: "application/json",
            path: "/openapi.json",
            statusCode: 200,
          },
        ],
        robotsPaths: [],
        scriptSources: [],
        sitemapUrls: [],
      },
    },
    lookupCount: 0,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "paths-2",
    technologies: [],
    warnings: [],
    website: null,
  };
  const requests: Array<{ method: string; url: string }> = [];
  const outcome = await runPublicIntelligenceStage(
    "example.test",
    "api-schema",
    {
      priorStageResults: { "paths-2": prior },
      publicFetcher: (async (
        input: URL | RequestInfo,
        init?: RequestInit,
      ) => {
        requests.push({
          method: init?.method ?? "GET",
          url: input.toString(),
        });
        return Response.json({
          openapi: "3.1.0",
          paths: {
            "/api/leads": {
              post: {
                requestBody: {
                  content: {
                    "application/json": {
                      schema: {
                        properties: {
                          company: { type: "string" },
                          email: { format: "email", type: "string" },
                        },
                        required: ["email"],
                        type: "object",
                      },
                    },
                  },
                },
                responses: {
                  "202": {
                    content: {
                      "application/json": {
                        schema: {
                          properties: {
                            accepted: { type: "boolean" },
                          },
                          type: "object",
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        });
      }) as typeof fetch,
      resolveAddresses: async () => ["93.184.216.34"],
    },
  );

  assert.deepEqual(requests, [
    { method: "GET", url: "https://example.test/openapi.json" },
  ]);
  assert.equal(outcome.intelligence.web?.apiSchemaAnalysis?.parsedDocumentCount, 1);
  assert.equal(outcome.intelligence.web?.apiSchemaAnalysis?.endpointCount, 1);
  const endpoint = outcome.intelligence.web?.apiSurface?.[0];
  assert.equal(endpoint?.method, "POST");
  assert.equal(endpoint?.urlTemplate, "https://example.test/api/leads");
  assert.ok(
    endpoint?.request.fields.some(
      (field) => field.name === "email" && field.required,
    ),
  );
  assert.ok(
    endpoint?.response.fields.some(
      (field) => field.name === "accepted",
    ),
  );
});

test("extracts only resolvable public JavaScript import specifiers", () => {
  assert.deepEqual(
    extractJavaScriptImports(
      `
        import "./entry.js";
        export { helper } from "../shared/helper.mjs";
        const lazy = import("/chunks/lazy.js");
        import React from "react";
        import("data:text/javascript,alert(1)");
        import("http://insecure.test/file.js");
      `,
      "https://example.test/assets/app.js",
    ),
    [
      "https://example.test/assets/entry.js",
      "https://example.test/chunks/lazy.js",
      "https://example.test/shared/helper.mjs",
    ],
  );
});

test("selects distinct high-value page templates from same-site URLs", () => {
  assert.deepEqual(
    selectRepresentativePageUrls(
      [
        "https://example.test/blog/one",
        "https://example.test/pricing",
        "https://example.test/login",
        "https://example.test/product",
        "https://example.test/pricing?campaign=two",
        "https://outside.test/pricing",
        "https://example.test/assets/app.js",
      ],
      "example.test",
      "https://www.example.test/",
      3,
    ),
    [
      "https://example.test/pricing",
      "https://example.test/login",
      "https://example.test/product",
    ],
  );
});

test("detects technology found only on a representative same-site page", async () => {
  const outcome = await runPublicIntelligenceStage(
    "example.test",
    "web-deep",
    {
      priorStageResults: {},
      publicFetcher: (async (input: URL | RequestInfo) => {
        const url = new URL(input instanceof URL ? input : input.toString());
        if (url.pathname === "/") {
          return new Response(
            `<html><body><a href="/pricing">Pricing</a></body></html>`,
            { headers: { "content-type": "text/html" }, status: 200 },
          );
        }
        if (url.pathname === "/sitemap.xml") {
          return new Response(
            [
              "<urlset>",
              "<url><loc>https://example.test/pricing</loc></url>",
              "<url><loc>https://example.test/login</loc></url>",
              "<url><loc>https://example.test/product</loc></url>",
              "</urlset>",
            ].join(""),
            { headers: { "content-type": "application/xml" }, status: 200 },
          );
        }
        if (url.pathname === "/pricing") {
          return new Response(
            `<html><head><script src="https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"></script></head></html>`,
            { headers: { "content-type": "text/html" }, status: 200 },
          );
        }
        if (url.pathname === "/login" || url.pathname === "/product") {
          return new Response("<html><body>Public page</body></html>", {
            headers: { "content-type": "text/html" },
            status: 200,
          });
        }
        return new Response(null, { status: 404 });
      }) as typeof fetch,
      resolveAddresses: async () => ["93.184.216.34"],
    },
  );

  assert.deepEqual(outcome.intelligence.web?.scannedPages, [
    "https://example.test/",
    "https://example.test/pricing",
    "https://example.test/login",
    "https://example.test/product",
  ]);
  assert.ok(
    outcome.technologies.some((technology) => technology.id === "onetrust"),
  );
  assert.ok(
    outcome.intelligence.web?.scriptSources.includes(
      "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js",
    ),
  );
});

test("blocks private targets before making an HTTP request", async () => {
  let fetched = false;
  await assert.rejects(
    safeFetchPublic("https://internal.test/metadata", {
      fetcher: (async () => {
        fetched = true;
        return new Response("secret");
      }) as typeof fetch,
      resolveAddresses: async () => ["127.0.0.1"],
    }),
    /private, local, or reserved/i,
  );
  assert.equal(fetched, false);
});

test("ships at least 500 deterministic DNS discovery labels", () => {
  assert.equal(DNS_BRUTE_LABELS.length, 500);
  assert.equal(new Set(DNS_BRUTE_LABELS).size, 500);
  for (const label of ["admin", "vpn", "jenkins", "grafana", "api-staging"]) {
    assert.ok(DNS_BRUTE_LABELS.includes(label));
  }
});

test("suppresses brute-force names that only match wildcard DNS", async () => {
  const wildcardA: DnsQueryResult = {
    authenticatedData: false,
    authorityRecords: [],
    name: "senderstack-baseline.acme.test",
    records: [
      {
        data: "203.0.113.10",
        name: "senderstack-baseline.acme.test",
        ttl: 300,
        type: "A",
      },
    ],
    responseCode: 0,
    type: "A",
  };
  const foundation: ReconStageResult = {
    dkim: [],
    domain: "acme.test",
    foundation: [],
    lookupCount: 1,
    mailRecords: [],
    serviceRecords: [wildcardA],
    spf: null,
    stage: "foundation",
    technologies: [],
    warnings: [],
    website: null,
  };
  const fetcher = (async (input: URL | RequestInfo) => {
    const url = new URL(input instanceof URL ? input : input.toString());
    const name = (url.searchParams.get("name") ?? "").toLowerCase();
    const type = (url.searchParams.get("type") ?? "A") as DnsRecordType;
    if (type !== "A") return Response.json({ AD: false, Status: 3 });
    return Response.json({
      AD: false,
      Answer: [
        {
          TTL: 300,
          data: "203.0.113.10",
          name: `${name}.`,
          type: TYPE_CODES.A,
        },
      ],
      Status: 0,
    });
  }) as typeof fetch;

  const outcome = await runPublicIntelligenceStage(
    "acme.test",
    "dns-brute-01",
    {
      fetcher,
      priorStageResults: { foundation },
      useSharedCache: false,
    },
  );

  assert.deepEqual(outcome.intelligence.subdomains, []);
  assert.match(outcome.warnings.join(" "), /wildcard DNS baseline/);
});

test("does not treat a site-wide authentication response as path existence", async () => {
  const outcome = await runPublicIntelligenceStage("acme.test", "paths-1", {
    priorStageResults: {},
    publicFetcher: (async () =>
      new Response(null, {
        headers: { "content-type": "text/html; charset=utf-8" },
        status: 401,
      })) as typeof fetch,
    resolveAddresses: async () => ["93.184.216.34"],
  });

  assert.deepEqual(outcome.intelligence.web?.paths, []);
  assert.deepEqual(outcome.technologies, []);
});

test("ignores package-registry search parameters echoed without matching records", async () => {
  const outcome = await runPublicIntelligenceStage("acme.test", "packages", {
    priorStageResults: {},
    publicFetcher: (async (input: URL | RequestInfo) => {
      const url = new URL(input instanceof URL ? input : input.toString());
      if (url.hostname === "search.maven.org") {
        return Response.json({
          response: { docs: [], numFound: 0 },
          responseHeader: {
            params: { q: 'g:"acme.test"' },
          },
        });
      }
      return Response.json({ error: "not found" }, { status: 404 });
    }) as typeof fetch,
    resolveAddresses: async () => ["93.184.216.34"],
  });

  assert.deepEqual(outcome.intelligence.packages, []);
  assert.deepEqual(outcome.technologies, []);
});

function createDnsFetcher(
  records: Record<string, string[]>,
): typeof fetch {
  return (async (input: URL | RequestInfo) => {
    const url = new URL(input instanceof URL ? input : input.toString());
    const name = (url.searchParams.get("name") ?? "").toLowerCase();
    const type = (url.searchParams.get("type") ?? "A") as DnsRecordType;
    const values = records[`${type}:${name}`];
    if (!values) return Response.json({ AD: false, Status: 3 });
    return Response.json({
      AD: false,
      Answer: values.map((value) => ({
        TTL: 300,
        data: value,
        name: `${name}.`,
        type: TYPE_CODES[type],
      })),
      Status: 0,
    });
  }) as typeof fetch;
}
