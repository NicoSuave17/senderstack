import assert from "node:assert/strict";
import test from "node:test";
import { fetchRenderedPage, SPIDER_CREDIT_CAP } from "../lib/spider/client";
import { detectWebChallenge } from "../lib/web/challenge";
import { runPublicIntelligenceStage } from "../lib/recon/intelligence";
import type { ReconStageResult } from "../lib/recon/types";

const RENDERED_HTML = `
  <!doctype html>
  <html>
    <head>
      <title>Rendered product</title>
      <script src="https://us.i.posthog.com/static/array.js"></script>
      <script>
        fetch("/api/leads", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ company: "Acme", email: "private@example.test" })
        });
      </script>
    </head>
    <body>Rendered</body>
  </html>
`;

test("classifies challenge pages and prevents their markup becoming evidence", () => {
  const challenge = detectWebChallenge({
    body: "<title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/a.js'></script>",
    statusCode: 403,
  });
  assert.equal(challenge.detected, true);
  assert.equal(challenge.provider, "Cloudflare");
});

test("uses one cost-capped rendered request and retains only normalized network shapes", async () => {
  let postedBody: Record<string, unknown> = {};
  const page = await fetchRenderedPage("https://example.test/", {
    apiKey: "secret-test-key",
    fetcher: (async (_input, init) => {
      assert.equal(
        new Headers(init?.headers).get("authorization"),
        "Bearer secret-test-key",
      );
      postedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return Response.json(
        {
          data: [
            {
              content: RENDERED_HTML,
              events: {
                requests: [
                  {
                    method: "POST",
                    postData: JSON.stringify({
                      company: "Acme",
                      email: "private@example.test",
                    }),
                    resourceType: "fetch",
                    url: "https://example.test/api/leads?token=secret&campaign=summer",
                  },
                ],
                responses: [
                  {
                    response: {
                      headers: { "content-type": "application/json" },
                      status: 201,
                    },
                    url: "https://example.test/api/leads?token=secret&campaign=summer",
                  },
                ],
              },
              final_url: "https://example.test/",
              headers: { "content-type": "text/html", server: "example" },
              status_code: 200,
            },
          ],
          credits_used: 23,
        },
      );
    }) as typeof fetch,
    now: () => new Date("2026-07-28T12:00:00.000Z"),
  });

  assert.equal(postedBody.max_credits_allowed, SPIDER_CREDIT_CAP);
  assert.equal(postedBody.max_credits_per_page, SPIDER_CREDIT_CAP);
  assert.deepEqual(postedBody.budget, { "*": 1 });
  assert.equal(page.summary.cacheMaxAgeHours, 24);
  assert.equal(page.summary.creditsUsed, 23);
  assert.equal(page.networkRequests.length, 1);
  assert.equal(
    page.networkRequests[0]?.urlTemplate,
    "https://example.test/api/leads?token=%7Bvalue%7D&campaign=%7Bvalue%7D",
  );
  assert.deepEqual(page.networkRequests[0]?.queryParameters, [
    "token",
    "campaign",
  ]);
  assert.deepEqual(page.networkRequests[0]?.requestBodyFields, [
    "company",
    "email",
  ]);
  assert.equal(
    JSON.stringify(page.networkRequests).includes("private@example.test"),
    false,
  );
  assert.equal(JSON.stringify(page).includes("secret-test-key"), false);
});

test("turns rendered HTML and network activity into provider and API evidence", async () => {
  const website: ReconStageResult = {
    dkim: [],
    domain: "example.test",
    foundation: [],
    lookupCount: 0,
    mailRecords: [],
    serviceRecords: [],
    spf: null,
    stage: "website",
    technologies: [],
    warnings: [],
    website: {
      bytesRead: 200,
      challengeProvider: "Cloudflare",
      challengeReason: "Cloudflare browser challenge",
      contentType: "text/html",
      embeddedResourceCount: 0,
      error: null,
      finalUrl: "https://example.test/",
      inlineScriptCount: 0,
      pageTitle: null,
      redirects: [],
      requestedUrl: "https://example.test/",
      scannedAt: "2026-07-28T12:00:00.000Z",
      scriptSourceCount: 0,
      source: "direct",
      status: "blocked",
      statusCode: 403,
    },
  };
  const outcome = await runPublicIntelligenceStage(
    "example.test",
    "spider-render",
    {
      priorStageResults: { website },
      spiderAllowed: true,
      spiderApiKey: "secret-test-key",
      spiderFetcher: (async () =>
        Response.json({
          data: [
            {
              content: RENDERED_HTML,
              events: {
                requests: [
                  {
                    method: "POST",
                    postData: JSON.stringify({
                      company: "Acme",
                      email: "private@example.test",
                    }),
                    resourceType: "fetch",
                    url: "https://example.test/api/leads?token=secret",
                  },
                ],
              },
              final_url: "https://example.test/",
              headers: { "content-type": "text/html" },
              status_code: 200,
            },
          ],
        })) as typeof fetch,
      spiderPrincipalId: "user-1",
      spiderQuotaConsumer: async () => true,
    },
  );

  assert.equal(outcome.website?.source, "spider-rendered");
  assert.equal(outcome.intelligence.web?.retrieval?.coverage, "spider-rendered");
  assert.equal(outcome.intelligence.web?.networkRequests?.length, 1);
  assert.ok(
    outcome.intelligence.web?.apiSurface?.some(
      (endpoint) =>
        endpoint.method === "POST" &&
        endpoint.urlTemplate.includes("/api/leads"),
    ),
  );
  assert.ok(outcome.technologies.some((technology) => technology.id === "posthog"));
});
