import { decodeDnsTxtData } from "@/lib/spf/parser";
import type {
  DnsQueryResult,
  DnsRecord,
  DnsRecordType,
} from "./types";

const DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query";
const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_CACHE_TTL_SECONDS = 3_600;
const MAX_STAGE_QUESTIONS = 46;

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

const CODE_TYPES = new Map(
  Object.entries(TYPE_CODES).map(([name, code]) => [
    code,
    name as DnsRecordType,
  ]),
);

type DnsJsonAnswer = {
  data: string;
  name: string;
  TTL: number;
  type: number;
};

type DnsJsonResponse = {
  AD?: boolean;
  Answer?: DnsJsonAnswer[];
  Authority?: DnsJsonAnswer[];
  Status: number;
};

export type DnsClientOptions = {
  cacheTtlSeconds?: number;
  endpoint?: string;
  fetcher?: typeof fetch;
  maxQuestions?: number;
  timeoutMs?: number;
  useSharedCache?: boolean;
};

export class DnsClient {
  readonly warnings = new Set<string>();
  private readonly cache = new Map<string, Promise<DnsQueryResult>>();
  private readonly completedQueries = new Map<string, DnsQueryResult>();
  private readonly cacheTtlSeconds: number;
  private readonly endpoint: string;
  private readonly fetcher: typeof fetch;
  private readonly maxQuestions: number;
  private readonly timeoutMs: number;
  private readonly useSharedCache: boolean;
  private questionCount = 0;

  constructor(options: DnsClientOptions = {}) {
    this.cacheTtlSeconds =
      options.cacheTtlSeconds ?? DEFAULT_CACHE_TTL_SECONDS;
    this.endpoint = options.endpoint ?? DNS_ENDPOINT;
    this.fetcher = options.fetcher ?? fetch;
    this.maxQuestions = options.maxQuestions ?? MAX_STAGE_QUESTIONS;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.useSharedCache =
      options.useSharedCache ?? options.fetcher === undefined;
  }

  get lookupCount(): number {
    return this.questionCount;
  }

  get observations(): DnsQueryResult[] {
    return [...this.completedQueries.values()];
  }

  query(name: string, type: DnsRecordType): Promise<DnsQueryResult> {
    const normalizedName = name.toLowerCase().replace(/\.$/, "");
    const key = `${normalizedName}:${type}`;
    const cached = this.cache.get(key);
    if (cached) return cached;

    if (this.questionCount >= this.maxQuestions) {
      return Promise.reject(
        new Error(
          `This scan stage reached its ${this.maxQuestions}-question DNS safety limit.`,
        ),
      );
    }

    this.questionCount += 1;
    const pending = this.performQuery(normalizedName, type).then((result) => {
      this.completedQueries.set(key, result);
      return result;
    });
    this.cache.set(key, pending);
    return pending;
  }

  async queryOptional(
    name: string,
    type: DnsRecordType,
  ): Promise<DnsQueryResult> {
    try {
      return await this.query(name, type);
    } catch (error) {
      this.warnings.add(
        error instanceof Error
          ? error.message
          : `The ${type} lookup for ${name} failed.`,
      );
      return {
        authenticatedData: false,
        authorityRecords: [],
        name,
        records: [],
        responseCode: -1,
        type,
      };
    }
  }

  private async performQuery(
    name: string,
    type: DnsRecordType,
  ): Promise<DnsQueryResult> {
    const requestUrl = new URL(this.endpoint);
    requestUrl.searchParams.set("name", name);
    requestUrl.searchParams.set("type", type);
    requestUrl.searchParams.set("do", "true");

    const cacheKey = new Request(requestUrl.toString());
    const sharedCache = this.useSharedCache ? getSharedCache() : null;

    if (sharedCache) {
      try {
        const hit = await sharedCache.match(cacheKey);
        if (hit) {
          return normalizeResponse(
            name,
            type,
            (await hit.json()) as DnsJsonResponse,
          );
        }
      } catch {
        // Shared caching is an optimization. Some managed Worker runtimes deny
        // access to caches.default, so cache errors must never discard DNS data.
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetcher(requestUrl, {
        headers: { accept: "application/dns-json" },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(
          `DNS resolver returned HTTP ${response.status} for ${type} ${name}.`,
        );
      }

      const payload = (await response.json()) as DnsJsonResponse;
      if (payload.Status !== 0 && payload.Status !== 3) {
        throw new Error(
          `DNS lookup for ${type} ${name} failed with status ${payload.Status}.`,
        );
      }

      if (sharedCache) {
        try {
          await sharedCache.put(
            cacheKey,
            Response.json(payload, {
              headers: {
                "cache-control": `public, max-age=${this.cacheTtlSeconds}`,
              },
            }),
          );
        } catch {
          // The resolver answer is still valid when the optional cache rejects.
        }
      }
      return normalizeResponse(name, type, payload);
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`DNS lookup for ${type} ${name} timed out.`);
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }
}

function getSharedCache(): Cache | null {
  try {
    if (!("caches" in globalThis)) return null;
    return (
      globalThis.caches as CacheStorage & {
        default: Cache;
      }
    ).default;
  } catch {
    // Managed runtimes may expose `caches` while denying `caches.default`.
    return null;
  }
}

export async function mapWithConcurrency<T, R>(
  values: T[],
  concurrency: number,
  mapper: (value: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(values.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (nextIndex < values.length) {
      const index = nextIndex;
      nextIndex += 1;
      results[index] = await mapper(values[index], index);
    }
  }

  await Promise.all(
    Array.from(
      { length: Math.min(Math.max(1, concurrency), values.length) },
      () => worker(),
    ),
  );
  return results;
}

function normalizeResponse(
  name: string,
  type: DnsRecordType,
  payload: DnsJsonResponse,
): DnsQueryResult {
  return {
    authenticatedData: Boolean(payload.AD),
    authorityRecords: normalizeRecords(payload.Authority ?? []),
    name,
    records: normalizeRecords(payload.Answer ?? []),
    responseCode: payload.Status,
    type,
  };
}

function normalizeRecords(answers: DnsJsonAnswer[]): DnsRecord[] {
  return answers.flatMap((answer) => {
      const answerType = CODE_TYPES.get(answer.type);
      if (!answerType) return [];
      return [
        {
          data:
            answerType === "TXT"
              ? decodeDnsTxtData(answer.data)
              : answer.data.replace(/\.$/, ""),
          name: answer.name.replace(/\.$/, ""),
          ttl: answer.TTL,
          type: answerType,
        } satisfies DnsRecord,
      ];
    });
}
