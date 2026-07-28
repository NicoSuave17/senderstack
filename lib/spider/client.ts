import type {
  SpiderRetrievalSummary,
  WebNetworkRequestEvidence,
} from "@/lib/recon/types";

const SPIDER_ENDPOINT = "https://api.spider.cloud/v1/unblocker";
const CACHE_MAX_AGE_MS = 86_400_000;
const DEFAULT_TIMEOUT_MS = 45_000;
const MAX_RESPONSE_BYTES = 8_000_000;
export const SPIDER_CREDIT_CAP = 100;

export type SpiderRenderedPage = {
  cookieNames: string[];
  finalUrl: string;
  headers: Headers;
  html: string;
  networkRequests: WebNetworkRequestEvidence[];
  pageTitle: string | null;
  statusCode: number;
  summary: SpiderRetrievalSummary;
};

export type SpiderFetchOptions = {
  apiKey: string;
  fetcher?: typeof fetch;
  now?: () => Date;
  timeoutMs?: number;
};

export class SpiderClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SpiderClientError";
  }
}

export async function fetchRenderedPage(
  url: string,
  options: SpiderFetchOptions,
): Promise<SpiderRenderedPage> {
  const apiKey = options.apiKey.trim();
  if (!apiKey) throw new SpiderClientError("Spider API key is not configured.");
  const target = new URL(url);
  if (
    target.protocol !== "https:" ||
    target.username ||
    target.password ||
    (target.port && target.port !== "443")
  ) {
    throw new SpiderClientError(
      "Spider targets must be credential-free HTTPS URLs on port 443.",
    );
  }

  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response: Response;
  try {
    response = await (options.fetcher ?? fetch)(SPIDER_ENDPOINT, {
      body: JSON.stringify({
        block_ads: false,
        block_analytics: false,
        block_stylesheets: true,
        budget: { "*": 1 },
        cache: {
          allowStale: false,
          maxAge: CACHE_MAX_AGE_MS,
          skipBrowser: false,
        },
        event_tracker: {
          requests: true,
          responses: true,
        },
        max_credits_allowed: SPIDER_CREDIT_CAP,
        max_credits_per_page: SPIDER_CREDIT_CAP,
        metadata: true,
        request: "chrome",
        request_timeout: Math.max(5, Math.min(45, Math.ceil(timeoutMs / 1_000))),
        respect_robots: true,
        return_cookies: true,
        return_format: "raw",
        return_headers: true,
        return_json_data: true,
        return_page_links: true,
        run_in_background: false,
        session: false,
        stealth: true,
        store_data: false,
        url: target.toString(),
      }),
      headers: {
        accept: "application/json",
        authorization: `Bearer ${apiKey}`,
        "content-type": "application/json",
      },
      method: "POST",
      signal: controller.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      throw new SpiderClientError(
        `Spider did not return within ${timeoutMs} ms.`,
      );
    }
    throw new SpiderClientError("Spider could not be reached.");
  } finally {
    clearTimeout(timer);
  }

  const declaredLength = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    await response.body?.cancel();
    throw new SpiderClientError(
      "Spider returned more data than SenderStack's response safety limit.",
    );
  }
  const responseText = await readBoundedText(response.body, MAX_RESPONSE_BYTES);
  if (!response.ok) {
    throw new SpiderClientError(
      `Spider returned HTTP ${response.status}${safeErrorSuffix(responseText)}.`,
    );
  }

  const parsed = parseJson(responseText);
  const page = locatePage(parsed);
  const html = page ? findHtml(page) : findHtml(parsed);
  if (!html) {
    throw new SpiderClientError("Spider returned no rendered HTML.");
  }
  const observedAt = (options.now ?? (() => new Date()))().toISOString();
  const headers = headersFromUnknown(
    page ? objectValue(page.headers) : objectValue(objectValue(parsed)?.headers),
  );
  const finalUrl =
    firstString(page, ["final_url", "finalUrl", "url"]) ??
    firstString(objectValue(parsed), ["final_url", "finalUrl", "url"]) ??
    target.toString();
  const statusCode =
    firstNumber(page, ["status_code", "statusCode", "status"]) ??
    firstNumber(objectValue(parsed), ["status_code", "statusCode", "status"]) ??
    200;
  const networkRequests = extractNetworkRequests(parsed, target.hostname, observedAt);
  const cookieNames = extractCookieNames(parsed);
  const creditsUsed =
    firstNumber(objectValue(parsed), [
      "credits_used",
      "creditsUsed",
      "cost_credits",
      "costCredits",
    ]) ??
    numericHeader(response.headers, [
      "x-spider-credits-used",
      "spider-credits-used",
    ]);

  return {
    cookieNames,
    finalUrl: safePublicUrl(finalUrl) ?? target.toString(),
    headers,
    html,
    networkRequests,
    pageTitle:
      firstString(objectValue(page?.metadata), ["title"]) ??
      firstString(objectValue(objectValue(parsed)?.metadata), ["title"]),
    statusCode,
    summary: {
      attempted: true,
      cacheMaxAgeHours: 24,
      checkedAt: observedAt,
      creditCap: SPIDER_CREDIT_CAP,
      creditsUsed,
      error: null,
      networkRequestCount: networkRequests.length,
      outcome: "recovered",
      source: "spider-unblocker",
    },
  };
}

function extractNetworkRequests(
  value: unknown,
  rootDomain: string,
  observedAt: string,
): WebNetworkRequestEvidence[] {
  const candidates: Record<string, unknown>[] = [];
  collectNetworkCandidates(value, candidates, 0);
  const merged = new Map<string, WebNetworkRequestEvidence>();
  for (const candidate of candidates.slice(0, 1_000)) {
    const request = objectValue(candidate.request);
    const response = objectValue(candidate.response);
    const rawUrl =
      firstString(candidate, ["url", "request_url", "requestUrl"]) ??
      firstString(request, ["url"]);
    if (!rawUrl) continue;
    const sanitized = sanitizeObservedUrl(rawUrl);
    if (!sanitized) continue;
    const explicitMethod =
      firstString(candidate, ["method"]) ??
      firstString(request, ["method"]);
    const sameUrl = [...merged.values()].find(
      (item) => item.urlTemplate === sanitized.urlTemplate,
    );
    const method = (explicitMethod ?? sameUrl?.method ?? "GET").toUpperCase();
    if (!/^[A-Z]{3,10}$/.test(method)) continue;
    const requestHeaders = headerNames(request?.headers ?? candidate.headers);
    const responseHeaders = headersFromUnknown(
      objectValue(response?.headers) ?? objectValue(candidate.response_headers),
    );
    const contentType =
      firstString(candidate, ["content_type", "contentType"]) ??
      responseHeaders.get("content-type");
    const bodyFields = payloadFieldNames(
      request?.postData ??
        request?.post_data ??
        candidate.postData ??
        candidate.post_data,
    );
    const resourceType =
      firstString(candidate, ["resource_type", "resourceType", "type"]) ??
      firstString(request, ["resource_type", "resourceType", "type"]);
    const statusCode =
      firstNumber(candidate, ["status_code", "statusCode", "status"]) ??
      firstNumber(response, ["status_code", "statusCode", "status"]);
    const evidence: WebNetworkRequestEvidence = {
      contentType,
      firstParty:
        sanitized.host === rootDomain ||
        sanitized.host.endsWith(`.${rootDomain}`),
      firstSeenAt: observedAt,
      headerNames: requestHeaders,
      host: sanitized.host,
      lastSeenAt: observedAt,
      method,
      path: sanitized.path,
      queryParameters: sanitized.queryParameters,
      requestBodyFields: bodyFields,
      resourceType,
      sensitiveValuesRedacted: true,
      statusCode,
      urlTemplate: sanitized.urlTemplate,
    };
    const key = `${method}:${sanitized.urlTemplate}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, evidence);
      continue;
    }
    existing.statusCode ??= statusCode;
    existing.contentType ??= contentType;
    existing.resourceType ??= resourceType;
    existing.headerNames = unique([...existing.headerNames, ...requestHeaders]);
    existing.requestBodyFields = unique([
      ...existing.requestBodyFields,
      ...bodyFields,
    ]);
  }
  return [...merged.values()].slice(0, 500);
}

function collectNetworkCandidates(
  value: unknown,
  output: Record<string, unknown>[],
  depth: number,
): void {
  if (depth > 5 || output.length >= 1_000) return;
  if (Array.isArray(value)) {
    for (const item of value) collectNetworkCandidates(item, output, depth + 1);
    return;
  }
  const object = objectValue(value);
  if (!object) return;
  const request = objectValue(object.request);
  if (
    firstString(object, ["url", "request_url", "requestUrl"]) ||
    firstString(request, ["url"])
  ) {
    output.push(object);
  }
  for (const [key, child] of Object.entries(object)) {
    if (
      /^(?:data|pages?|results?)$|(?:events?|network|requests?|responses?|tracker|resources?)/i.test(
        key,
      )
    ) {
      collectNetworkCandidates(child, output, depth + 1);
    }
  }
}

function sanitizeObservedUrl(value: string): {
  host: string;
  path: string;
  queryParameters: string[];
  urlTemplate: string;
} | null {
  try {
    const url = new URL(value);
    if (!["http:", "https:", "ws:", "wss:"].includes(url.protocol)) return null;
    if (url.username || url.password) return null;
    url.hash = "";
    const queryParameters = unique([...url.searchParams.keys()].map(safeName));
    url.search = "";
    for (const name of queryParameters) url.searchParams.append(name, "{value}");
    url.pathname = url.pathname
      .split("/")
      .map((segment) =>
        /^\d{3,}$|^[0-9a-f]{8}-[0-9a-f-]{27,}$|^[A-Za-z0-9_-]{24,}$/i.test(
          segment,
        )
          ? "{id}"
          : segment,
      )
      .join("/");
    return {
      host: url.hostname.toLowerCase(),
      path: url.pathname,
      queryParameters,
      urlTemplate: url.toString(),
    };
  } catch {
    return null;
  }
}

function payloadFieldNames(value: unknown): string[] {
  if (typeof value !== "string") {
    const object = objectValue(value);
    return object ? Object.keys(object).map(safeName).slice(0, 50) : [];
  }
  if (value.length > 100_000) return [];
  try {
    const parsed = JSON.parse(value);
    const object = objectValue(parsed);
    return object ? Object.keys(object).map(safeName).slice(0, 50) : [];
  } catch {
    try {
      return unique([...new URLSearchParams(value).keys()].map(safeName)).slice(
        0,
        50,
      );
    } catch {
      return [];
    }
  }
}

function extractCookieNames(value: unknown): string[] {
  const names = new Set<string>();
  const visit = (candidate: unknown, depth: number): void => {
    if (depth > 4 || names.size >= 100) return;
    if (Array.isArray(candidate)) {
      for (const item of candidate) visit(item, depth + 1);
      return;
    }
    const object = objectValue(candidate);
    if (!object) return;
    const name = firstString(object, ["name", "cookie_name", "cookieName"]);
    if (name && /^[A-Za-z0-9_.-]{1,128}$/.test(name)) names.add(name);
    for (const [key, child] of Object.entries(object)) {
      if (/cookies?/i.test(key)) visit(child, depth + 1);
    }
  };
  visit(value, 0);
  return [...names].sort();
}

function locatePage(value: unknown): Record<string, unknown> | null {
  if (Array.isArray(value)) {
    return value.map(objectValue).find((item) => item && findHtml(item)) ?? null;
  }
  const root = objectValue(value);
  if (!root) return null;
  for (const key of ["data", "pages", "result", "results"]) {
    const child = root[key];
    if (Array.isArray(child)) {
      const page = child.map(objectValue).find((item) => item && findHtml(item));
      if (page) return page;
    }
    const object = objectValue(child);
    if (object && findHtml(object)) return object;
  }
  return findHtml(root) ? root : null;
}

function findHtml(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/<!doctype\s+html|<html\b|<head\b|<body\b/i.test(trimmed.slice(0, 8_192))) {
      return value;
    }
    const nested = parseJson(value);
    return nested === value ? null : findHtml(nested);
  }
  const object = objectValue(value);
  if (!object) return null;
  for (const key of ["content", "html", "body", "raw", "result"]) {
    const found = findHtml(object[key]);
    if (found) return found;
  }
  return null;
}

async function readBoundedText(
  body: ReadableStream<Uint8Array> | null,
  limit: number,
): Promise<string> {
  if (!body) return "";
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let bytesRead = 0;
  let output = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    bytesRead += value.byteLength;
    if (bytesRead > limit) {
      await reader.cancel();
      throw new SpiderClientError(
        "Spider returned more data than SenderStack's response safety limit.",
      );
    }
    output += decoder.decode(value, { stream: true });
  }
  return output + decoder.decode();
}

function headersFromUnknown(
  value: Record<string, unknown> | null,
): Headers {
  const headers = new Headers();
  if (!value) return headers;
  for (const [name, rawValue] of Object.entries(value)) {
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/.test(name)) continue;
    if (typeof rawValue === "string" && rawValue.length <= 8_000) {
      headers.set(name, rawValue);
    }
  }
  return headers;
}

function headerNames(value: unknown): string[] {
  const object = objectValue(value);
  if (object) return Object.keys(object).map(safeName).slice(0, 100);
  if (!Array.isArray(value)) return [];
  return unique(
    value.flatMap((item) => {
      const object = objectValue(item);
      const name = object ? firstString(object, ["name", "key"]) : null;
      return name ? [safeName(name)] : [];
    }),
  ).slice(0, 100);
}

function safeName(value: string): string {
  return value.trim().replace(/[^A-Za-z0-9_.:[\]-]/g, "").slice(0, 128);
}

function safePublicUrl(value: string): string | null {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol)) return null;
    url.username = "";
    url.password = "";
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

function safeErrorSuffix(value: string): string {
  const parsed = objectValue(parseJson(value));
  const message = parsed
    ? firstString(parsed, ["error", "message", "detail"])
    : null;
  return message ? `: ${message.slice(0, 300)}` : "";
}

function parseJson(value: string): unknown {
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

function objectValue(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function firstString(
  value: Record<string, unknown> | null,
  keys: string[],
): string | null {
  if (!value) return null;
  for (const key of keys) {
    const selected = value[key];
    if (typeof selected === "string" && selected.trim()) return selected.trim();
  }
  return null;
}

function firstNumber(
  value: Record<string, unknown> | null,
  keys: string[],
): number | null {
  if (!value) return null;
  for (const key of keys) {
    const selected = value[key];
    if (typeof selected === "number" && Number.isFinite(selected)) return selected;
    if (
      typeof selected === "string" &&
      selected.trim() &&
      Number.isFinite(Number(selected))
    ) {
      return Number(selected);
    }
  }
  return null;
}

function numericHeader(headers: Headers, names: string[]): number | null {
  for (const name of names) {
    const value = Number(headers.get(name));
    if (Number.isFinite(value) && value >= 0) return value;
  }
  return null;
}

function unique(values: string[]): string[] {
  return [...new Set(values.filter(Boolean))];
}
