import assert from "node:assert/strict";
import test from "node:test";
import { DnsClient } from "../lib/recon/dns";
import { parseDkimFinding } from "../lib/recon/parsers";
import { CNAME_SUBDOMAINS, assembleReconResult, runReconStage } from "../lib/recon/stages";
import { RECON_STAGE_IDS, type DnsRecordType, type ReconStageResult } from "../lib/recon/types";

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
  NS: 2,
  SOA: 6,
  SRV: 33,
  SVCB: 64,
  TLSA: 52,
  TXT: 16,
};

test("runs every DNS-only stage and assembles a comprehensive report", async () => {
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
  });

  const stages: Partial<Record<(typeof RECON_STAGE_IDS)[number], ReconStageResult>> =
    {};
  for (const stage of RECON_STAGE_IDS) {
    stages[stage] = await runReconStage("acme.test", stage, {
      fetcher,
      useSharedCache: false,
    });
  }

  const report = assembleReconResult("acme.test", stages);
  assert.equal(report.schemaVersion, 2);
  assert.equal(report.coverage.completedStages.length, 7);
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
      "microsoft-365",
      "zendesk",
    ].filter((id) => !report.technologies.some((tool) => tool.id === id)),
    [],
  );
  assert.ok(report.lookupCount > 100);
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
      default: {
        match: async () => {
          throw new Error("This Worker is not permitted to access the default cache.");
        },
        put: async () => {
          throw new Error("This Worker is not permitted to access the default cache.");
        },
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
    assert.deepEqual([...client.warnings], []);
  } finally {
    if (originalCaches) {
      Object.defineProperty(globalThis, "caches", originalCaches);
    } else {
      Reflect.deleteProperty(globalThis, "caches");
    }
  }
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
