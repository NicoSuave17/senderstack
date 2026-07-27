import { isDnsName } from "../domain";
import {
  detectProviders,
  type DetectedProvider,
  type SpfEvidence,
} from "./catalog";
import {
  decodeDnsTxtData,
  mechanismDomain,
  parseSpfRecord,
  type ParsedSpfTerm,
} from "./parser";

const DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const MAX_RECURSION_DEPTH = 10;
const MAX_DNS_LOOKUPS = 32;
const SPF_SPEC_LOOKUP_LIMIT = 10;
const DNS_TIMEOUT_MS = 5_000;

type DnsJsonAnswer = {
  data: string;
  name: string;
  TTL: number;
  type: number;
};

type DnsJsonResponse = {
  Answer?: DnsJsonAnswer[];
  Status: number;
};

export type SpfDnsQuery = {
  authenticatedData: false;
  authorityRecords: [];
  name: string;
  records: Array<{
    data: string;
    name: string;
    ttl: number;
    type: "TXT";
  }>;
  responseCode: number;
  type: "TXT";
};

export type ResolvedSpfRecord = {
  depth: number;
  domain: string;
  parentDomain: string | null;
  record: string;
  terms: ParsedSpfTerm[];
  via: "include" | "redirect" | "root";
};

export type SpfResolution = {
  checkedDomain: string;
  error: string | null;
  evaluationLookupCount: number;
  lookupCount: number;
  providers: DetectedProvider[];
  records: ResolvedSpfRecord[];
  rootRecord: string | null;
  status: "error" | "healthy" | "no_spf" | "warning";
  unmatchedIncludes: string[];
  warnings: string[];
  dnsQueries?: SpfDnsQuery[];
};

export type ResolveSpfOptions = {
  fetcher?: typeof fetch;
  timeoutMs?: number;
};

export async function resolveSpf(
  domain: string,
  options: ResolveSpfOptions = {},
): Promise<SpfResolution> {
  const fetcher = options.fetcher ?? fetch;
  const timeoutMs = options.timeoutMs ?? DNS_TIMEOUT_MS;
  const startedWith = domain.toLowerCase().replace(/\.$/, "");
  const cache = new Map<string, string[]>();
  const visiting = new Set<string>();
  const records: ResolvedSpfRecord[] = [];
  const evidence: SpfEvidence[] = [
    {
      mechanism: "record",
      sourceDomain: startedWith,
      targetDomain: startedWith,
    },
  ];
  const warnings = new Set<string>();
  let evaluationLookupCount = 0;
  let lookupCount = 0;
  let rootRecord: string | null = null;
  const dnsQueries: SpfDnsQuery[] = [];

  async function querySpfRecords(name: string): Promise<string[]> {
    const cached = cache.get(name);
    if (cached) return cached;

    if (lookupCount >= MAX_DNS_LOOKUPS) {
      throw new Error(
        `Inspection stopped after ${MAX_DNS_LOOKUPS} DNS lookups to protect the service.`,
      );
    }

    lookupCount += 1;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const url = new URL(DNS_ENDPOINT);
      url.searchParams.set("name", name);
      url.searchParams.set("type", "TXT");
      const response = await fetcher(url, {
        headers: { accept: "application/dns-json" },
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`DNS resolver returned HTTP ${response.status}.`);
      }

      const payload = (await response.json()) as DnsJsonResponse;
      dnsQueries.push({
        authenticatedData: false,
        authorityRecords: [],
        name,
        records: (payload.Answer ?? [])
          .filter((answer) => answer.type === 16)
          .map((answer) => ({
            data: decodeDnsTxtData(answer.data),
            name: answer.name.toLowerCase().replace(/\.$/, ""),
            ttl: answer.TTL,
            type: "TXT" as const,
          })),
        responseCode: payload.Status,
        type: "TXT",
      });
      if (payload.Status === 3) {
        throw new Error(`${name} does not exist in DNS.`);
      }
      if (payload.Status !== 0) {
        throw new Error(`DNS lookup for ${name} failed with status ${payload.Status}.`);
      }

      const matches = (payload.Answer ?? [])
        .filter((answer) => answer.type === 16)
        .map((answer) => decodeDnsTxtData(answer.data))
        .filter((value) => /^v=spf1(?:\s|$)/i.test(value));

      cache.set(name, matches);
      return matches;
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`DNS lookup for ${name} timed out.`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }

  async function visit(
    name: string,
    depth: number,
    parentDomain: string | null,
    via: "include" | "redirect" | "root",
  ): Promise<void> {
    if (depth > MAX_RECURSION_DEPTH) {
      warnings.add(
        `Stopped following ${name} after ${MAX_RECURSION_DEPTH} nested SPF records.`,
      );
      return;
    }

    if (visiting.has(name)) {
      warnings.add(`Circular SPF reference detected at ${name}.`);
      return;
    }

    visiting.add(name);
    try {
      const spfRecords = await querySpfRecords(name);
      if (spfRecords.length === 0) {
        if (via !== "root") {
          warnings.add(`${name} is referenced by SPF but has no SPF record.`);
        }
        return;
      }

      if (spfRecords.length > 1) {
        warnings.add(
          `${name} publishes multiple SPF records; receivers may treat this as a permanent error.`,
        );
      }

      const selectedRecord = spfRecords[0];
      if (via === "root") rootRecord = selectedRecord;
      const parsed = parseSpfRecord(selectedRecord);
      records.push({
        depth,
        domain: name,
        parentDomain,
        record: parsed.record,
        terms: parsed.terms,
        via,
      });

      for (const term of parsed.terms) {
        if (
          ["a", "exists", "include", "mx", "ptr", "redirect"].includes(term.kind)
        ) {
          evaluationLookupCount += 1;
          if (evaluationLookupCount === SPF_SPEC_LOOKUP_LIMIT + 1) {
            warnings.add(
              `The SPF graph contains more than ${SPF_SPEC_LOOKUP_LIMIT} DNS-triggering mechanisms, which can cause SPF evaluation failures.`,
            );
          }
        }

        if (term.kind !== "include" && term.kind !== "redirect") continue;

        const target = mechanismDomain(term);
        if (!target || !isDnsName(target)) {
          warnings.add(
            `Could not inspect dynamic or invalid ${term.kind} value in ${name}: ${term.raw}.`,
          );
          continue;
        }

        evidence.push({
          mechanism: term.kind,
          sourceDomain: name,
          targetDomain: target,
        });

        try {
          await visit(target, depth + 1, name, term.kind);
        } catch (error) {
          warnings.add(
            error instanceof Error
              ? error.message
              : `Could not inspect the SPF record at ${target}.`,
          );
        }
      }
    } finally {
      visiting.delete(name);
    }
  }

  try {
    await visit(startedWith, 0, null, "root");
  } catch (error) {
    return {
      checkedDomain: startedWith,
      error: error instanceof Error ? error.message : "The DNS lookup failed.",
      dnsQueries,
      evaluationLookupCount,
      lookupCount,
      providers: [],
      records,
      rootRecord,
      status: "error",
      unmatchedIncludes: [],
      warnings: [...warnings],
    };
  }

  const { providers, unmatchedIncludes } = detectProviders(evidence);
  if (!rootRecord) {
    return {
      checkedDomain: startedWith,
      dnsQueries,
      error: null,
      evaluationLookupCount,
      lookupCount,
      providers,
      records,
      rootRecord,
      status: "no_spf",
      unmatchedIncludes,
      warnings: [...warnings],
    };
  }

  return {
    checkedDomain: startedWith,
    dnsQueries,
    error: null,
    evaluationLookupCount,
    lookupCount,
    providers,
    records,
    rootRecord,
    status: warnings.size > 0 ? "warning" : "healthy",
    unmatchedIncludes,
    warnings: [...warnings],
  };
}
