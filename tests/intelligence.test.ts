import assert from "node:assert/strict";
import test from "node:test";
import { runPublicIntelligenceStage } from "../lib/recon/intelligence";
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
