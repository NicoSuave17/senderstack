import assert from "node:assert/strict";
import test from "node:test";
import { parseApiKeyId } from "../lib/auth/api-key-format";
import {
  pkceChallenge,
  randomToken,
  sha256,
  timingSafeEqualText,
} from "../lib/auth/crypto";
import { senderStackOpenApi } from "../lib/api/openapi";
import {
  dependenciesForStage,
  readyReconStages,
  reconProgress,
} from "../lib/recon/plan";
import {
  DNS_BRUTE_STAGE_IDS,
  RECON_STAGE_IDS,
} from "../lib/recon/types";

test("creates fixed-shape API key identifiers without exposing weak prefixes", () => {
  const id = randomToken(9);
  const secret = randomToken(32);
  const token = `ssk_live_${id}_${secret}`;

  assert.equal(id.length, 12);
  assert.equal(secret.length, 43);
  assert.equal(parseApiKeyId(token), id);
  assert.equal(parseApiKeyId(`${token}x`), null);
  assert.equal(parseApiKeyId("ssk_live_short_secret"), null);
});

test("hashes secrets deterministically and compares them safely", async () => {
  const first = await sha256("senderstack-secret");
  const second = await sha256("senderstack-secret");
  const different = await sha256("different-secret");

  assert.equal(first, second);
  assert.notEqual(first, different);
  assert.equal(await timingSafeEqualText(first, second), true);
  assert.equal(await timingSafeEqualText(first, different), false);
  assert.equal(await pkceChallenge("verifier"), await sha256("verifier"));
});

test("exposes only dependency-ready reconnaissance stages", () => {
  assert.deepEqual(readyReconStages([]), ["foundation"]);

  const afterFoundation = readyReconStages(["foundation"]);
  assert.ok(afterFoundation.length > 10);
  assert.equal(afterFoundation.includes("foundation"), false);
  assert.equal(afterFoundation.includes("asn"), false);
  assert.equal(afterFoundation.includes("paths-1"), false);
  assert.equal(afterFoundation.includes("api-schema"), false);
  assert.equal(afterFoundation.includes("cve"), false);

  const addressDiscovery = [
    "foundation",
    "ct",
    ...DNS_BRUTE_STAGE_IDS,
  ] as const;
  assert.equal(
    readyReconStages(addressDiscovery).includes("asn"),
    true,
  );
  assert.deepEqual(dependenciesForStage("asn"), addressDiscovery);
  assert.deepEqual(dependenciesForStage("api-schema"), [
    "foundation",
    "spider-render",
    "web-deep",
    "paths-1",
    "paths-2",
    "js-analysis",
  ]);
  assert.equal(reconProgress(RECON_STAGE_IDS), 100);
});

test("publishes a versioned OpenAPI contract for every public endpoint", () => {
  const spec = senderStackOpenApi("https://senderstack.example");

  assert.equal(spec.openapi, "3.1.0");
  assert.equal(spec.servers[0]?.url, "https://senderstack.example");
  assert.deepEqual(spec.security, [{ bearerAuth: [] }]);
  assert.ok(spec.paths["/api/v1/scans"]);
  assert.ok(spec.paths["/api/v1/scans/{scanId}"]);
  assert.ok(spec.paths["/api/v1/scans/{scanId}/stages/{stage}"]);
  assert.ok(spec.paths["/api/v1/url-crawls"]);
  assert.ok(spec.paths["/api/v1/url-crawls/{crawlId}"]);
  assert.ok(spec.paths["/api/v1/url-crawls/{crawlId}/advance"]);
  assert.ok(spec.paths["/api/v1/history"]);
  assert.equal(
    spec.components.schemas.UrlCrawlEnvelope.properties.data.$ref,
    "#/components/schemas/UrlInventory",
  );
  assert.deepEqual(
    spec.components.schemas.UrlInventoryRecord.properties.resourceType.enum,
    ["api-endpoint", "page", "route-pattern"],
  );
  assert.ok(
    spec.components.schemas.UrlCrawlCoverage.required.includes(
      "archiveQueriesProcessed",
    ),
  );
  const domainInput =
    spec.paths["/api/v1/scans"].post.requestBody.content["application/json"]
      .schema.properties.domain;
  assert.match(domainInput.description, /Email addresses are rejected/);
  const stageParameter =
    spec.paths["/api/v1/scans/{scanId}/stages/{stage}"].post.parameters.find(
      (parameter) => "name" in parameter && parameter.name === "stage",
    );
  assert.ok(
    stageParameter &&
      "schema" in stageParameter &&
      stageParameter.schema,
  );
  assert.deepEqual(
    stageParameter.schema.enum,
    RECON_STAGE_IDS,
  );
});
