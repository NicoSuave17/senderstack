import assert from "node:assert/strict";
import test from "node:test";
import {
  discoverApiSchemaUrls,
  discoverApiSurfaceFromHtml,
  discoverApiSurfaceFromJavaScript,
  discoverApiSurfaceFromOpenApi,
  discoverApiSurfaceFromSourceMap,
  mergeApiSurface,
} from "../lib/recon/api-discovery";

const observedAt = "2026-07-27T22:00:00.000Z";

test("extracts HTML form methods and field shapes without retaining values", () => {
  const surface = discoverApiSurfaceFromHtml(
    `
      <form action="/api/signup?campaign=summer-secret" method="post">
        <input name="email" type="email" required value="person@example.com">
        <input name="password" type="password" value="not-for-storage">
        <input name="csrf_token" type="hidden" value="csrf-secret">
        <button type="submit">Join</button>
      </form>
    `,
    {
      domain: "example.com",
      observedAt,
      pageUrl: "https://example.com/pricing",
    },
  );

  assert.equal(surface.length, 1);
  assert.equal(surface[0]?.method, "POST");
  assert.equal(
    surface[0]?.urlTemplate,
    "https://example.com/api/signup?campaign={value}",
  );
  assert.deepEqual(
    surface[0]?.request.fields.map((field) => field.name),
    ["email", "password", "csrf_token", "campaign"],
  );
  assert.equal(surface[0]?.sources[0]?.sourceType, "html-form");
  const serialized = JSON.stringify(surface);
  for (const secret of [
    "summer-secret",
    "person@example.com",
    "not-for-storage",
    "csrf-secret",
  ]) {
    assert.equal(serialized.includes(secret), false, `leaked ${secret}`);
  }
});

test("extracts fetch, Axios, XHR, WebSocket, and SSE request shapes", () => {
  const surface = discoverApiSurfaceFromJavaScript(
    `
      const api = axios.create({ baseURL: "https://api.example.com/v2/" });
      api.post("users/123456", {
        email: currentUser.email,
        password: "literal-password"
      }, {
        headers: {
          Authorization: "Bearer literal-token",
          "Content-Type": "application/json"
        }
      });

      fetch(\`/api/accounts/\${accountId}?token=literal-query-secret\`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          profile: { displayName: "Visible only while parsing" },
          enabled: true
        })
      });

      const request = new XMLHttpRequest();
      request.open("PUT", "/api/items/987654");
      request.setRequestHeader("X-Api-Key", "literal-api-key");
      request.send(JSON.stringify({ quantity: 2 }));

      new WebSocket("wss://stream.example.com/socket?token=socket-secret");
      new EventSource("/api/events?cursor=cursor-secret");
    `,
    {
      domain: "example.com",
      observedAt,
      pageUrl: "https://example.com/app",
      sourceType: "javascript",
      sourceUrl: "https://example.com/assets/app.js",
    },
  );

  assert.equal(surface.length, 5);
  const axios = surface.find((endpoint) =>
    endpoint.urlTemplate.includes("api.example.com/v2/users/{id}"),
  );
  assert.equal(axios?.method, "POST");
  assert.deepEqual(
    axios?.request.fields.map((field) => field.name),
    ["email", "password", "id"],
  );
  assert.deepEqual(axios?.request.headerNames, [
    "Authorization",
    "Content-Type",
  ]);
  assert.deepEqual(axios?.authHints, [
    "Authorization header: Authorization",
  ]);

  const fetchEndpoint = surface.find((endpoint) =>
    endpoint.urlTemplate.includes("/api/accounts/{value}"),
  );
  assert.equal(fetchEndpoint?.method, "PATCH");
  assert.ok(
    fetchEndpoint?.request.fields.some(
      (field) => field.name === "profile.displayName",
    ),
  );
  assert.ok(
    fetchEndpoint?.request.fields.some((field) => field.name === "enabled"),
  );

  const xhr = surface.find((endpoint) =>
    endpoint.urlTemplate.includes("/api/items/{id}"),
  );
  assert.equal(xhr?.method, "PUT");
  assert.ok(
    xhr?.request.fields.some((field) => field.name === "quantity"),
  );
  assert.deepEqual(xhr?.authHints, ["API key header: X-Api-Key"]);

  assert.ok(surface.some((endpoint) => endpoint.protocol === "websocket"));
  assert.ok(surface.some((endpoint) => endpoint.protocol === "sse"));

  const serialized = JSON.stringify(surface);
  for (const secret of [
    "literal-password",
    "literal-token",
    "literal-query-secret",
    "literal-api-key",
    "socket-secret",
    "cursor-secret",
    "Visible only while parsing",
  ]) {
    assert.equal(serialized.includes(secret), false, `leaked ${secret}`);
  }
});

test("parses public OpenAPI YAML into operations and redacted schemas", () => {
  const surface = discoverApiSurfaceFromOpenApi(
    `
openapi: 3.1.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /contacts/{contactId}:
    post:
      parameters:
        - in: path
          name: contactId
          required: true
          schema:
            type: string
        - in: query
          name: expand
          schema:
            type: string
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [email]
              properties:
                email:
                  type: string
                  format: email
                  example: private@example.com
                profile:
                  type: object
                  properties:
                    company:
                      type: string
                      example: Secret Company
      responses:
        "201":
          content:
            application/json:
              schema:
                type: object
                properties:
                  id:
                    type: string
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    `,
    {
      domain: "example.com",
      observedAt,
      sourceUrl: "https://example.com/openapi.yaml",
    },
  );

  assert.equal(surface.length, 1);
  assert.equal(surface[0]?.method, "POST");
  assert.equal(
    surface[0]?.urlTemplate,
    "https://api.example.com/v1/contacts/{contactId}",
  );
  assert.ok(
    surface[0]?.request.fields.some(
      (field) =>
        field.name === "email" &&
        field.type === "string:email" &&
        field.required,
    ),
  );
  assert.ok(
    surface[0]?.request.fields.some(
      (field) => field.name === "profile.company",
    ),
  );
  assert.ok(
    surface[0]?.response.fields.some((field) => field.name === "id"),
  );
  assert.deepEqual(surface[0]?.response.statusCodes, ["201"]);
  assert.ok(surface[0]?.authHints.some((hint) => hint.includes("bearerAuth")));
  const serialized = JSON.stringify(surface);
  assert.equal(serialized.includes("private@example.com"), false);
  assert.equal(serialized.includes("Secret Company"), false);
});

test("finds only first-party advertised API schemas", () => {
  assert.deepEqual(
    discoverApiSchemaUrls(
      `
        SwaggerUIBundle({ url: "/docs/openapi.json" });
        const external = "https://attacker.example/openapi.json";
        const protectedDoc = "/openapi.json?token=public-but-sensitive";
      `,
      "https://example.com/docs",
      "example.com",
    ),
    ["https://example.com/docs/openapi.json"],
  );
});

test("extracts original request evidence from public source maps", () => {
  const surface = discoverApiSurfaceFromSourceMap(
    JSON.stringify({
      sources: ["../src/client.ts"],
      sourcesContent: [
        `
          export async function createLead(input) {
            return fetch("/api/leads", {
              method: "POST",
              body: JSON.stringify({ email: input.email, company: input.company })
            });
          }
        `,
      ],
      version: 3,
    }),
    {
      domain: "example.com",
      observedAt,
      pageUrl: "https://example.com/",
      sourceMapUrl: "https://example.com/assets/app.js.map",
    },
  );

  assert.equal(surface[0]?.method, "POST");
  assert.deepEqual(
    surface[0]?.request.fields.map((field) => field.name),
    ["email", "company"],
  );
  assert.equal(surface[0]?.sources[0]?.sourceType, "source-map");
  assert.match(surface[0]?.sources[0]?.sourceUrl ?? "", /client\.ts/);
});

test("merges multiple evidence sources without duplicating an endpoint", () => {
  const html = discoverApiSurfaceFromHtml(
    `<script>fetch("/api/status")</script>`,
    {
      domain: "example.com",
      observedAt,
      pageUrl: "https://example.com/",
    },
  );
  const javascript = discoverApiSurfaceFromJavaScript(
    `fetch("/api/status", { method: "GET" });`,
    {
      domain: "example.com",
      observedAt,
      pageUrl: "https://example.com/",
      sourceType: "javascript",
      sourceUrl: "https://example.com/app.js",
    },
  );
  const merged = mergeApiSurface(html, javascript);

  assert.equal(merged.length, 1);
  assert.equal(merged[0]?.method, "GET");
  assert.equal(merged[0]?.confidence, "strong");
  assert.equal(merged[0]?.sources.length, 2);
});
