import assert from "node:assert/strict";
import test from "node:test";
import {
  classifyWarning,
  groupWarnings,
  summarizeDnsCoverage,
  summarizeScriptHosts,
} from "../lib/reporting";
import type { DnsQueryResult } from "../lib/recon/types";

test("classifies collection failures separately from domain configuration", () => {
  assert.equal(
    classifyWarning("Wayback request timed out.").category,
    "collection",
  );
  assert.equal(
    classifyWarning("No DMARC policy is published.").category,
    "configuration",
  );
  assert.equal(
    classifyWarning("Wildcard DNS answers were suppressed.").category,
    "suppression",
  );
});

test("deduplicates and groups scan notes by interpretation impact", () => {
  const groups = groupWarnings([
    "Wayback request timed out.",
    "Wayback request timed out.",
    "No SPF record is published.",
  ]);
  assert.equal(groups.length, 2);
  assert.equal(groups[0]?.category, "configuration");
  assert.equal(groups[1]?.category, "collection");
  assert.equal(groups[1]?.items.length, 1);
});

test("summarizes positive and negative DNS evidence without mixing authority records", () => {
  const queries: DnsQueryResult[] = [
    {
      authenticatedData: true,
      authorityRecords: [],
      name: "example.com",
      records: [
        {
          data: "192.0.2.1",
          name: "example.com",
          ttl: 300,
          type: "A",
        },
      ],
      responseCode: 0,
      type: "A",
    },
    {
      authenticatedData: false,
      authorityRecords: [
        {
          data: "example.com hostmaster.example.com 1 2 3 4 5",
          name: "example.com",
          ttl: 300,
          type: "SOA",
        },
      ],
      name: "missing.example.com",
      records: [],
      responseCode: 3,
      type: "A",
    },
  ];
  assert.deepEqual(summarizeDnsCoverage(queries), [
    {
      answeredOwners: 1,
      answerRecords: 1,
      attemptedOwners: 2,
      authenticatedOwners: 1,
      authorityRecords: 1,
      type: "A",
    },
  ]);
});

test("groups script sources into first-party and third-party hosts", () => {
  assert.deepEqual(
    summarizeScriptHosts(
      [
        "https://cdn.example.com/app.js",
        "https://cdn.example.com/vendor.js",
        "https://static.vendor.test/tag.js",
      ],
      "example.com",
    ),
    [
      {
        firstParty: false,
        host: "static.vendor.test",
        references: 1,
      },
      {
        firstParty: true,
        host: "cdn.example.com",
        references: 2,
      },
    ],
  );
});
