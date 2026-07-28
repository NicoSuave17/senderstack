import assert from "node:assert/strict";
import test from "node:test";
import {
  DomainInputError,
  isPlainEmailInput,
  normalizeDomainInput,
  normalizeDomainScanInput,
} from "../lib/domain";
import { detectProviders } from "../lib/spf/catalog";
import {
  decodeDnsTxtData,
  mechanismDomain,
  parseSpfRecord,
} from "../lib/spf/parser";
import { resolveSpf } from "../lib/spf/resolver";

test("normalizes domains, URLs, and email addresses", () => {
  assert.equal(normalizeDomainInput("Example.COM"), "example.com");
  assert.equal(
    normalizeDomainInput("https://www.Example.com/pricing"),
    "www.example.com",
  );
  assert.equal(normalizeDomainInput("person@Example.com"), "example.com");
  assert.throws(() => normalizeDomainInput("localhost"), DomainInputError);
});

test("routes plain email input away from the domain scan", () => {
  assert.equal(isPlainEmailInput("person@example.com"), true);
  assert.equal(isPlainEmailInput("https://person@example.com/path"), false);
  assert.equal(isPlainEmailInput("example.com"), false);
  assert.throws(
    () => normalizeDomainScanInput("person@example.com"),
    /Use the email lookup instead/,
  );
  assert.equal(normalizeDomainScanInput("https://example.com"), "example.com");
});

test("joins DNS TXT fragments and parses SPF terms", () => {
  const record = decodeDnsTxtData(
    '"v=spf1 include:_spf.google.com " "redirect=example.net"',
  );
  assert.equal(
    record,
    "v=spf1 include:_spf.google.com redirect=example.net",
  );

  const parsed = parseSpfRecord(record);
  assert.equal(parsed.terms[0].kind, "include");
  assert.equal(parsed.terms[0].value, "_spf.google.com");
  assert.equal(parsed.terms[1].kind, "redirect");
  assert.equal(mechanismDomain(parsed.terms[1]), "example.net");
});

test("identifies providers from exact or nested catalog domains", () => {
  const result = detectProviders([
    {
      mechanism: "include",
      sourceDomain: "example.com",
      targetDomain: "_spf.google.com",
    },
    {
      mechanism: "include",
      sourceDomain: "example.com",
      targetDomain: "subdomain.sendgrid.net",
    },
    {
      mechanism: "include",
      sourceDomain: "example.com",
      targetDomain: "not-sendgrid.net",
    },
  ]);

  assert.deepEqual(
    result.providers.map((provider) => provider.id),
    ["google-workspace", "sendgrid"],
  );
  assert.deepEqual(result.unmatchedIncludes, ["not-sendgrid.net"]);
});

test("recursively resolves includes and deduplicates providers", async () => {
  const fetcher = createDnsFetcher({
    "acme.test": [
      "v=spf1 include:_spf.google.com include:sendgrid.net ~all",
    ],
    "_spf.google.com": [
      "v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all",
    ],
    "_netblocks.google.com": ["v=spf1 ip4:192.0.2.0/24 ~all"],
    "_netblocks2.google.com": ["v=spf1 ip6:2001:db8::/32 ~all"],
    "sendgrid.net": ["v=spf1 ip4:198.51.100.0/24 ~all"],
  });

  const result = await resolveSpf("acme.test", { fetcher });
  assert.equal(result.status, "healthy");
  assert.equal(result.lookupCount, 5);
  assert.equal(result.records.length, 5);
  assert.deepEqual(
    result.providers.map((provider) => provider.id),
    ["google-workspace", "sendgrid"],
  );
  assert.equal(
    result.providers.find((provider) => provider.id === "google-workspace")
      ?.evidence.length,
    3,
  );
});

test("reports circular references without retrying forever", async () => {
  const fetcher = createDnsFetcher({
    "loop.test": ["v=spf1 include:a.loop.test ~all"],
    "a.loop.test": ["v=spf1 include:loop.test ~all"],
  });

  const result = await resolveSpf("loop.test", { fetcher });
  assert.equal(result.status, "warning");
  assert.equal(result.lookupCount, 2);
  assert.ok(
    result.warnings.some((warning) =>
      warning.includes("Circular SPF reference"),
    ),
  );
});

test("returns a saved-check-friendly no-SPF state", async () => {
  const result = await resolveSpf("plain.test", {
    fetcher: createDnsFetcher({ "plain.test": [] }),
  });

  assert.equal(result.status, "no_spf");
  assert.equal(result.error, null);
  assert.equal(result.rootRecord, null);
  assert.equal(result.lookupCount, 1);
});

test("warns when the SPF evaluation exceeds ten DNS mechanisms", async () => {
  const mechanisms = Array.from(
    { length: 11 },
    (_, index) => `a:sender-${index}.example.test`,
  ).join(" ");
  const result = await resolveSpf("limit.test", {
    fetcher: createDnsFetcher({
      "limit.test": [`v=spf1 ${mechanisms} ~all`],
    }),
  });

  assert.equal(result.evaluationLookupCount, 11);
  assert.equal(result.lookupCount, 1);
  assert.equal(result.status, "warning");
  assert.ok(
    result.warnings.some((warning) =>
      warning.includes("more than 10 DNS-triggering mechanisms"),
    ),
  );
});

function createDnsFetcher(
  records: Record<string, string[]>,
): typeof fetch {
  return (async (input: URL | RequestInfo) => {
    const url = new URL(input instanceof URL ? input : input.toString());
    const name = url.searchParams.get("name") ?? "";
    const values = records[name];
    if (values === undefined) {
      return Response.json({ Status: 3 });
    }

    return Response.json({
      Answer: values.map((value) => ({
        TTL: 300,
        data: JSON.stringify(value),
        name: `${name}.`,
        type: 16,
      })),
      Status: 0,
    });
  }) as typeof fetch;
}
