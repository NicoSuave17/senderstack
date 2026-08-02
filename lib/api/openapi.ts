import { RECON_STAGE_IDS } from "@/lib/recon/types";

export function senderStackOpenApi(origin: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "SenderStack API",
      version: "2026-08-02",
      description:
        "Run bounded public-domain intelligence scans and query SenderStack's first-party historical indexes.",
    },
    servers: [{ url: origin }],
    security: [{ bearerAuth: [] }],
    tags: [
      { name: "Scans", description: "Create and advance domain scans." },
      {
        name: "URL inventories",
        description:
          "Build resumable, robots-aware inventories from public metadata, JavaScript, framework files, archives, and directly verified pages.",
      },
      {
        name: "History",
        description: "Query accumulated DNS, subdomain, analytics, and technology history.",
      },
    ],
    paths: {
      "/api/v1/scans": {
        post: {
          operationId: "createScan",
          summary: "Create a domain scan",
          description:
            "Creates a scan, completes its foundation stage, and returns the stages that are ready to run.",
          tags: ["Scans"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  required: ["domain"],
                  properties: {
                    domain: {
                      type: "string",
                      description:
                        "A public domain or URL. Email addresses are rejected because GHunt email lookups require the user's authenticated local bridge in the SenderStack web app.",
                      examples: ["example.com"],
                    },
                  },
                },
              },
            },
          },
          responses: {
            "202": {
              description: "Scan accepted and foundation stage completed.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ScanEnvelope" },
                },
              },
            },
            "400": { $ref: "#/components/responses/BadRequest" },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/api/v1/scans/{scanId}": {
        get: {
          operationId: "getScan",
          summary: "Get scan status or result",
          tags: ["Scans"],
          parameters: [{ $ref: "#/components/parameters/ScanId" }],
          responses: {
            "200": {
              description: "Current scan state and result when complete.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ScanEnvelope" },
                },
              },
            },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "404": { $ref: "#/components/responses/NotFound" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/api/v1/scans/{scanId}/stages/{stage}": {
        post: {
          operationId: "runScanStage",
          summary: "Run one ready scan stage",
          description:
            "Run stages returned in readyStages. Independent ready stages may be called concurrently, with no more than four in flight.",
          tags: ["Scans"],
          parameters: [
            { $ref: "#/components/parameters/ScanId" },
            {
              in: "path",
              name: "stage",
              required: true,
              schema: { type: "string", enum: [...RECON_STAGE_IDS] },
            },
          ],
          responses: {
            "200": {
              description: "Stage completed.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ScanEnvelope" },
                },
              },
            },
            "400": { $ref: "#/components/responses/BadRequest" },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "404": { $ref: "#/components/responses/NotFound" },
            "409": {
              description: "The requested stage is waiting for dependencies.",
            },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/api/v1/url-crawls": {
        post: {
          operationId: "createUrlCrawl",
          summary: "Create or resume a deep URL inventory",
          description:
            "The domain must already exist in the caller's SenderStack inventory. This separate crawl uses bounded public read-only requests, respects robots.txt when present, and never promises discovery of private or unlinked routes. API and dynamic-route templates are stored as evidence and are not invoked.",
          tags: ["URL inventories"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  required: ["domain"],
                  properties: {
                    domain: { type: "string", examples: ["example.com"] },
                    maxPages: {
                      type: "integer",
                      minimum: 25,
                      maximum: 1000,
                      default: 500,
                    },
                    maxDepth: {
                      type: "integer",
                      minimum: 1,
                      maximum: 12,
                      default: 6,
                    },
                  },
                },
              },
            },
          },
          responses: {
            "202": {
              description: "URL crawl created or an active crawl returned.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/UrlCrawlEnvelope" },
                },
              },
            },
            "400": { $ref: "#/components/responses/BadRequest" },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "409": { description: "Run the standard domain scan first." },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/api/v1/url-crawls/{crawlId}": {
        get: {
          operationId: "getUrlCrawl",
          summary: "Read a URL inventory and its coverage",
          tags: ["URL inventories"],
          parameters: [{ $ref: "#/components/parameters/CrawlId" }],
          responses: {
            "200": {
              description: "Saved URL evidence, dates, states, and crawl coverage.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/UrlCrawlEnvelope" },
                },
              },
            },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "404": { $ref: "#/components/responses/NotFound" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/api/v1/url-crawls/{crawlId}/advance": {
        post: {
          operationId: "advanceUrlCrawl",
          summary: "Process the next bounded URL crawl batch",
          tags: ["URL inventories"],
          parameters: [{ $ref: "#/components/parameters/CrawlId" }],
          responses: {
            "200": {
              description: "The next batch completed.",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/UrlCrawlEnvelope" },
                },
              },
            },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "404": { $ref: "#/components/responses/NotFound" },
            "409": { description: "Another batch is already processing." },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
      "/api/v1/history": {
        get: {
          operationId: "queryHistory",
          summary: "Query historical intelligence",
          description:
            "Provide exactly one of domain, hostname, analyticsId, or technologyId.",
          tags: ["History"],
          parameters: [
            {
              in: "query",
              name: "domain",
              schema: { type: "string" },
            },
            {
              in: "query",
              name: "hostname",
              schema: { type: "string" },
            },
            {
              in: "query",
              name: "analyticsId",
              schema: { type: "string" },
            },
            {
              in: "query",
              name: "technologyId",
              schema: { type: "string" },
            },
          ],
          responses: {
            "200": {
              description: "Historical records matching the query.",
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    required: ["data"],
                    properties: {
                      data: { type: "object", additionalProperties: true },
                    },
                  },
                },
              },
            },
            "400": { $ref: "#/components/responses/BadRequest" },
            "401": { $ref: "#/components/responses/Unauthorized" },
            "429": { $ref: "#/components/responses/RateLimited" },
          },
        },
      },
    },
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "SenderStack API key",
          description:
            "Generate a key in the SenderStack developer account. Keys begin with ssk_live_.",
        },
      },
      parameters: {
        CrawlId: {
          in: "path",
          name: "crawlId",
          required: true,
          schema: { type: "string", format: "uuid" },
        },
        ScanId: {
          in: "path",
          name: "scanId",
          required: true,
          schema: { type: "string", format: "uuid" },
        },
      },
      schemas: {
        ScanEnvelope: {
          type: "object",
          required: ["data", "links"],
          properties: {
            data: {
              type: "object",
              additionalProperties: true,
              description:
                "Scan state. readyStages contains work that may be safely run next.",
            },
            links: {
              type: "object",
              additionalProperties: { type: "string", format: "uri" },
            },
          },
        },
        UrlCrawlEnvelope: {
          type: "object",
          required: ["data", "links"],
          properties: {
            data: {
              $ref: "#/components/schemas/UrlInventory",
            },
            links: {
              type: "object",
              additionalProperties: { type: "string", format: "uri" },
            },
          },
        },
        UrlInventory: {
          type: "object",
          additionalProperties: false,
          required: ["coverage", "records", "session"],
          properties: {
            coverage: {
              oneOf: [
                { $ref: "#/components/schemas/UrlCrawlCoverage" },
                { type: "null" },
              ],
            },
            records: {
              type: "array",
              items: { $ref: "#/components/schemas/UrlInventoryRecord" },
            },
            session: {
              oneOf: [
                { $ref: "#/components/schemas/UrlCrawlSession" },
                { type: "null" },
              ],
            },
          },
        },
        UrlCrawlCoverage: {
          type: "object",
          additionalProperties: false,
          required: [
            "archiveQueriesProcessed",
            "blockedCount",
            "discoverySourceCounts",
            "errorCount",
            "exhaustive",
            "feedDocumentsProcessed",
            "frontierRemaining",
            "limitReason",
            "maxDepth",
            "maxPages",
            "pagesProcessed",
            "scriptDocumentsProcessed",
            "sitemapDocumentsProcessed",
            "sourceExhausted",
            "structuredDocumentsProcessed",
            "urlsDiscovered",
          ],
          properties: {
            archiveQueriesProcessed: { type: "integer", minimum: 0 },
            blockedCount: { type: "integer", minimum: 0 },
            discoverySourceCounts: {
              type: "object",
              additionalProperties: { type: "integer", minimum: 0 },
              description: "Record counts by discovery source. One record can have multiple sources.",
            },
            errorCount: { type: "integer", minimum: 0 },
            exhaustive: {
              type: "boolean",
              const: false,
              description: "Always false because an outside crawler cannot prove every private or unlinked route is known.",
            },
            feedDocumentsProcessed: { type: "integer", minimum: 0 },
            frontierRemaining: { type: "integer", minimum: 0 },
            limitReason: { type: ["string", "null"] },
            maxDepth: { type: "integer", minimum: 1, maximum: 12 },
            maxPages: { type: "integer", minimum: 25, maximum: 1000 },
            pagesProcessed: { type: "integer", minimum: 0 },
            scriptDocumentsProcessed: { type: "integer", minimum: 0 },
            sitemapDocumentsProcessed: { type: "integer", minimum: 0 },
            sourceExhausted: { type: "boolean" },
            structuredDocumentsProcessed: { type: "integer", minimum: 0 },
            urlsDiscovered: { type: "integer", minimum: 0 },
          },
        },
        UrlCrawlSession: {
          type: "object",
          additionalProperties: false,
          required: ["completedAt", "crawlId", "domain", "error", "startedAt", "status", "updatedAt"],
          properties: {
            completedAt: { type: ["string", "null"], format: "date-time" },
            crawlId: { type: "string", format: "uuid" },
            domain: { type: "string" },
            error: { type: ["string", "null"] },
            startedAt: { type: "string", format: "date-time" },
            status: {
              type: "string",
              enum: ["advancing", "complete", "failed", "limit-reached", "running"],
            },
            updatedAt: { type: "string", format: "date-time" },
          },
        },
        UrlInventoryRecord: {
          type: "object",
          additionalProperties: false,
          required: [
            "archiveFirstSeenAt",
            "archiveLastSeenAt",
            "canonicalUrl",
            "confidence",
            "contentType",
            "crawlDepth",
            "discoveredFrom",
            "discoverySources",
            "firstSeenAt",
            "historical",
            "lastCheckedAt",
            "lastSeenAt",
            "normalizedPath",
            "redirectUrl",
            "resourceType",
            "state",
            "statusCode",
            "title",
            "url",
          ],
          properties: {
            archiveFirstSeenAt: {
              type: ["string", "null"],
              format: "date-time",
              description: "Earliest capture in the bounded public-archive evidence returned for this crawl.",
            },
            archiveLastSeenAt: {
              type: ["string", "null"],
              format: "date-time",
              description: "Latest capture in the bounded public-archive evidence returned for this crawl.",
            },
            canonicalUrl: { type: ["string", "null"], format: "uri" },
            confidence: { type: "string", enum: ["confirmed", "strong", "indicative"] },
            contentType: { type: ["string", "null"] },
            crawlDepth: { type: "integer", minimum: 0 },
            discoveredFrom: { type: ["string", "null"], format: "uri" },
            discoverySources: { type: "array", items: { type: "string" } },
            firstSeenAt: {
              type: "string",
              format: "date-time",
              description: "When SenderStack first added this path to its own inventory.",
            },
            historical: { type: "boolean" },
            lastCheckedAt: { type: ["string", "null"], format: "date-time" },
            lastSeenAt: { type: "string", format: "date-time" },
            normalizedPath: { type: "string" },
            redirectUrl: { type: ["string", "null"], format: "uri" },
            resourceType: {
              type: "string",
              enum: ["api-endpoint", "page", "route-pattern"],
            },
            state: {
              type: "string",
              enum: [
                "auth-required",
                "blocked",
                "discovered",
                "error",
                "historical-only",
                "live",
                "not-found",
                "redirect",
                "robots-blocked",
                "route-pattern",
                "soft-404",
              ],
            },
            statusCode: { type: ["integer", "null"] },
            title: { type: ["string", "null"] },
            url: { type: "string", format: "uri" },
          },
        },
        Error: {
          type: "object",
          required: ["error"],
          properties: {
            error: {
              type: "object",
              required: ["code", "message"],
              properties: {
                code: { type: "string" },
                message: { type: "string" },
              },
            },
          },
        },
      },
      responses: {
        BadRequest: {
          description: "The request is invalid.",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        Unauthorized: {
          description: "The API key is missing, invalid, expired, or revoked.",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        NotFound: {
          description: "The requested account-owned scan does not exist.",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        RateLimited: {
          description: "The API key exceeded a minute or daily limit.",
          headers: {
            "Retry-After": {
              schema: { type: "integer" },
              description: "Seconds before this request should be retried.",
            },
          },
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
      },
    },
  };
}
