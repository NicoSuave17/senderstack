import { RECON_STAGE_IDS } from "@/lib/recon/types";
import { EMAIL_RECON_STAGE_IDS } from "@/lib/email-recon/types";

export function senderStackOpenApi(origin: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "SenderStack API",
      version: "2026-07-27",
      description:
        "Run bounded public-domain intelligence scans and query SenderStack's first-party historical indexes.",
    },
    servers: [{ url: origin }],
    security: [{ bearerAuth: [] }],
    tags: [
      { name: "Scans", description: "Create and advance domain scans." },
      {
        name: "Email lookups",
        description:
          "Create and advance account-owned public email exposure lookups.",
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
                        "A public domain or URL. Email addresses are rejected; use /api/v1/email-lookups.",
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
      "/api/v1/email-lookups": {
        post: {
          operationId: "createEmailLookup",
          summary: "Create an email exposure lookup",
          description:
            "Creates an account-owned lookup and completes validation. The complete email address is sent to HIBP and configured exact-address lookup sources; Gravatar receives only the MD5 hash computed locally. No message is sent to the inbox.",
          tags: ["Email lookups"],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  required: ["email"],
                  properties: {
                    email: {
                      type: "string",
                      format: "email",
                      examples: ["security@example.com"],
                    },
                  },
                },
              },
            },
          },
          responses: {
            "202": {
              description:
                "Lookup accepted and email validation stage completed.",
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
      "/api/v1/email-lookups/{scanId}": {
        get: {
          operationId: "getEmailLookup",
          summary: "Get email lookup status or result",
          tags: ["Email lookups"],
          parameters: [{ $ref: "#/components/parameters/ScanId" }],
          responses: {
            "200": {
              description:
                "Current lookup state, itemized coverage, and result when complete.",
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
      "/api/v1/email-lookups/{scanId}/stages/{stage}": {
        post: {
          operationId: "runEmailLookupStage",
          summary: "Run one ready email lookup stage",
          description:
            "Run stages returned in readyStages. Independent ready stages may be called concurrently.",
          tags: ["Email lookups"],
          parameters: [
            { $ref: "#/components/parameters/ScanId" },
            {
              in: "path",
              name: "stage",
              required: true,
              schema: {
                type: "string",
                enum: [...EMAIL_RECON_STAGE_IDS],
              },
            },
          ],
          responses: {
            "200": {
              description: "Email lookup stage completed.",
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
