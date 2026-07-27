import { DnsClient } from "@/lib/recon/dns";
import type { DnsQueryResult } from "@/lib/recon/types";

export type EmailReconContext = {
  client: DnsClient;
  fetcher: typeof fetch;
  resolveAddresses: (hostname: string) => Promise<string[]>;
  warnings: Set<string>;
};

export type EmailReconOptions = {
  fetcher?: typeof fetch;
  resolveAddresses?: (hostname: string) => Promise<string[]>;
};

export function createEmailReconContext(
  options: EmailReconOptions = {},
): EmailReconContext {
  const client = new DnsClient({
    fetcher: options.fetcher,
    maxQuestions: 10,
  });
  const resolveAddresses =
    options.resolveAddresses ??
    (async (hostname: string) => {
      const result = await resolveHostAddresses(hostname, client);
      return result;
    });
  return {
    client,
    fetcher: options.fetcher ?? fetch,
    resolveAddresses,
    warnings: new Set<string>(),
  };
}

async function resolveHostAddresses(
  hostname: string,
  client: DnsClient,
): Promise<string[]> {
  const [aResult, aaaaResult] = await Promise.all([
    client.queryOptional(hostname, "A"),
    client.queryOptional(hostname, "AAAA"),
  ]);
  return [
    ...aResult.records.map((r) => r.data),
    ...aaaaResult.records.map((r) => r.data),
  ];
}

export type JsonFetchResult<T> = {
  data: T | null;
  statusCode: number;
  warnings: string[];
};

export async function fetchJson<T>(
  url: string,
  context: EmailReconContext,
  options: {
    headers?: HeadersInit;
    maxBytes?: number;
    timeoutMs?: number;
  } = {},
): Promise<JsonFetchResult<T>> {
  const { safeFetchPublic, decodeBody } = await import("@/lib/web/safe-fetch");
  try {
    const result = await safeFetchPublic(url, {
      fetcher: context.fetcher,
      headers: options.headers,
      maxBytes: options.maxBytes ?? 500_000,
      resolveAddresses: context.resolveAddresses,
      timeoutMs: options.timeoutMs ?? 8_000,
    });
    if (result.statusCode === 404) {
      return { data: null, statusCode: 404, warnings: [] };
    }
    if (result.statusCode < 200 || result.statusCode >= 300) {
      return {
        data: null,
        statusCode: result.statusCode,
        warnings: [`HTTP ${result.statusCode} from ${url}`],
      };
    }
    const body = decodeBody(result.body);
    try {
      return {
        data: JSON.parse(body) as T,
        statusCode: result.statusCode,
        warnings: [],
      };
    } catch {
      return {
        data: null,
        statusCode: result.statusCode,
        warnings: [`Invalid JSON from ${url}`],
      };
    }
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown fetch error";
    return {
      data: null,
      statusCode: 0,
      warnings: [`${url}: ${message}`],
    };
  }
}

export type HeadFetchResult = {
  exists: boolean;
  statusCode: number;
  warnings: string[];
};

export async function fetchHead(
  url: string,
  context: EmailReconContext,
  options: {
    headers?: HeadersInit;
    timeoutMs?: number;
  } = {},
): Promise<HeadFetchResult> {
  const { safeFetchPublic } = await import("@/lib/web/safe-fetch");
  try {
    const result = await safeFetchPublic(url, {
      fetcher: context.fetcher,
      headers: options.headers,
      method: "HEAD",
      resolveAddresses: context.resolveAddresses,
      timeoutMs: options.timeoutMs ?? 8_000,
    });
    return {
      exists: result.statusCode >= 200 && result.statusCode < 400,
      statusCode: result.statusCode,
      warnings: [],
    };
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown fetch error";
    return {
      exists: false,
      statusCode: 0,
      warnings: [`${url}: ${message}`],
    };
  }
}

export type DnsQueryResultExport = DnsQueryResult;
