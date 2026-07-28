import { DnsClient } from "@/lib/recon/dns";
import type {
  DetectedTechnology,
  DnsQueryResult,
  WebsiteScanReport,
} from "@/lib/recon/types";
import {
  detectWebsiteTechnologies,
  type WebsiteCandidate,
} from "./catalog";
import {
  assertPublicHost,
  UnsafePublicTargetError,
} from "./safe-fetch";
import { detectWebChallenge } from "./challenge";

const DEFAULT_TIMEOUT_MS = 8_000;
const MAX_HTML_BYTES = 1_500_000;
const MAX_REDIRECTS = 3;
const MAX_CANDIDATES_PER_KIND = 250;
const SAFE_HEADER_NAMES = new Set([
  "cf-ray",
  "server",
  "via",
  "x-akamai-transformed",
  "x-amz-cf-id",
  "x-generator",
  "x-powered-by",
  "x-served-by",
  "x-shopid",
  "x-shopify-stage",
  "x-vercel-id",
]);

export type WebsiteScanOptions = {
  fetcher?: typeof fetch;
  initialDnsResults?: DnsQueryResult[];
  maxHtmlBytes?: number;
  resolveAddresses?: (hostname: string) => Promise<string[]>;
  timeoutMs?: number;
};

export type WebsiteScanOutcome = {
  dnsObservations: DnsQueryResult[];
  lookupCount: number;
  report: WebsiteScanReport;
  technologies: DetectedTechnology[];
  warnings: string[];
};

type FetchResult = {
  body: string;
  bytesRead: number;
  contentType: string | null;
  finalUrl: string;
  headers: Headers;
  redirects: string[];
  statusCode: number;
  truncated: boolean;
};

type ExtractedPage = {
  candidates: WebsiteCandidate[];
  embeddedResourceCount: number;
  inlineScriptCount: number;
  pageTitle: string | null;
  scriptSourceCount: number;
};

export async function scanWebsite(
  domain: string,
  options: WebsiteScanOptions = {},
): Promise<WebsiteScanOutcome> {
  const requestedUrl = `https://${domain}/`;
  const scannedAt = new Date().toISOString();
  let lookupCount = 0;
  const dnsObservations: DnsQueryResult[] = [];

  try {
    const initialAddresses = addressesFromDns(
      options.initialDnsResults ?? [],
    );
    const addressResolver = async (hostname: string): Promise<string[]> => {
      if (options.resolveAddresses) {
        return options.resolveAddresses(hostname);
      }
      const client = new DnsClient({ maxQuestions: 4 });
      const [a, aaaa] = await Promise.all([
        client.queryOptional(hostname, "A"),
        client.queryOptional(hostname, "AAAA"),
      ]);
      lookupCount += client.lookupCount;
      dnsObservations.push(...client.observations);
      return addressesFromDns([a, aaaa]);
    };

    await assertPublicHost(
      domain,
      initialAddresses.length > 0
        ? async () => initialAddresses
        : addressResolver,
    );
    const fetched = await fetchWebsiteHtml(requestedUrl, {
      fetcher: options.fetcher ?? fetch,
      maxHtmlBytes: options.maxHtmlBytes ?? MAX_HTML_BYTES,
      resolveAddresses: addressResolver,
      timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    });
    const extracted = extractWebsiteCandidates(
      fetched.body,
      fetched.finalUrl,
      fetched.headers,
    );
    const challenge = detectWebChallenge({
      body: fetched.body,
      headers: fetched.headers,
      statusCode: fetched.statusCode,
    });
    const status =
      challenge.detected
        ? "blocked"
        : fetched.truncated ||
            fetched.statusCode < 200 ||
            fetched.statusCode >= 400
        ? "limited"
        : "scanned";
    const warnings: string[] = [];
    if (fetched.truncated) {
      warnings.push(
        `Website scan stopped after ${options.maxHtmlBytes ?? MAX_HTML_BYTES} bytes.`,
      );
    }
    if (challenge.detected) {
      warnings.push(
        `Direct website coverage was blocked: ${challenge.reason}. Challenge HTML was excluded from detections.`,
      );
    } else if (fetched.statusCode < 200 || fetched.statusCode >= 400) {
      warnings.push(
        `Website returned HTTP ${fetched.statusCode}; detections may describe an error or challenge page.`,
      );
    }

    return {
      dnsObservations,
      lookupCount,
      report: {
        bytesRead: fetched.bytesRead,
        challengeProvider: challenge.provider,
        challengeReason: challenge.reason,
        contentType: fetched.contentType,
        embeddedResourceCount: challenge.detected
          ? 0
          : extracted.embeddedResourceCount,
        error: null,
        finalUrl: fetched.finalUrl,
        inlineScriptCount: challenge.detected ? 0 : extracted.inlineScriptCount,
        pageTitle: challenge.detected ? null : extracted.pageTitle,
        redirects: fetched.redirects,
        requestedUrl,
        scannedAt,
        scriptSourceCount: challenge.detected ? 0 : extracted.scriptSourceCount,
        source: "direct",
        status,
        statusCode: fetched.statusCode,
      },
      technologies: challenge.detected
        ? []
        : detectWebsiteTechnologies(extracted.candidates),
      warnings,
    };
  } catch (error) {
    const message = errorMessage(error);
    const blocked =
      error instanceof UnsafePublicTargetError ||
      error instanceof UnsupportedWebsiteResponseError;
    return {
      dnsObservations,
      lookupCount,
      report: {
        bytesRead: 0,
        challengeProvider: null,
        challengeReason: null,
        contentType: null,
        embeddedResourceCount: 0,
        error: message,
        finalUrl: null,
        inlineScriptCount: 0,
        pageTitle: null,
        redirects: [],
        requestedUrl,
        scannedAt,
        scriptSourceCount: 0,
        source: "direct",
        status: blocked ? "blocked" : "unavailable",
        statusCode: null,
      },
      technologies: [],
      warnings: [`Website scan: ${message}`],
    };
  }
}

export function analyzeWebsiteHtml(
  html: string,
  finalUrl = "https://example.com/",
  headers = new Headers({ "content-type": "text/html" }),
): {
  report: Pick<
    WebsiteScanReport,
    | "embeddedResourceCount"
    | "inlineScriptCount"
    | "pageTitle"
    | "scriptSourceCount"
  >;
  technologies: DetectedTechnology[];
} {
  const extracted = extractWebsiteCandidates(html, finalUrl, headers);
  return {
    report: {
      embeddedResourceCount: extracted.embeddedResourceCount,
      inlineScriptCount: extracted.inlineScriptCount,
      pageTitle: extracted.pageTitle,
      scriptSourceCount: extracted.scriptSourceCount,
    },
    technologies: detectWebsiteTechnologies(extracted.candidates),
  };
}

async function fetchWebsiteHtml(
  requestedUrl: string,
  options: {
    fetcher: typeof fetch;
    maxHtmlBytes: number;
    resolveAddresses: (hostname: string) => Promise<string[]>;
    timeoutMs: number;
  },
): Promise<FetchResult> {
  let currentUrl = new URL(requestedUrl);
  const redirects: string[] = [];

  for (let redirectCount = 0; redirectCount <= MAX_REDIRECTS; redirectCount += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs);
    let response: Response;
    try {
      response = await options.fetcher(currentUrl, {
        headers: {
          accept: "text/html,application/xhtml+xml;q=0.9",
          "user-agent": "SenderStack Website Scanner/1.0",
        },
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Website request timed out after ${options.timeoutMs} ms.`);
      }
      throw new Error("The website could not be reached over HTTPS.");
    } finally {
      clearTimeout(timer);
    }

    if (isRedirect(response.status)) {
      const location = response.headers.get("location");
      await response.body?.cancel();
      if (!location) {
        throw new Error("Website returned a redirect without a destination.");
      }
      if (redirectCount === MAX_REDIRECTS) {
        throw new Error(`Website exceeded the ${MAX_REDIRECTS}-redirect limit.`);
      }

      const nextUrl = new URL(location, currentUrl);
      if (
        nextUrl.protocol !== "https:" ||
        (nextUrl.port && nextUrl.port !== "443") ||
        nextUrl.username ||
        nextUrl.password
      ) {
        throw new UnsafePublicTargetError(
          "Website redirect was blocked because it was not a credential-free HTTPS URL.",
        );
      }
      await assertPublicHost(nextUrl.hostname, options.resolveAddresses);
      redirects.push(nextUrl.toString());
      currentUrl = nextUrl;
      continue;
    }

    const declaredLength = Number(
      response.headers.get("content-length") ?? "0",
    );
    if (
      Number.isFinite(declaredLength) &&
      declaredLength > options.maxHtmlBytes
    ) {
      await response.body?.cancel();
      throw new UnsupportedWebsiteResponseError(
        `Website HTML is larger than the ${options.maxHtmlBytes}-byte safety limit.`,
      );
    }

    const contentType = response.headers.get("content-type");
    const body = await readBoundedBody(response.body, options.maxHtmlBytes);
    const declaredHtml = Boolean(
      contentType && /text\/html|application\/xhtml\+xml/i.test(contentType),
    );
    if (!declaredHtml && !looksLikeHtml(body.text)) {
      throw new UnsupportedWebsiteResponseError(
        contentType
          ? `Website returned ${contentType.split(";")[0]} instead of HTML.`
          : "Website response did not contain recognizable HTML.",
      );
    }

    return {
      body: body.text,
      bytesRead: body.bytesRead,
      contentType,
      finalUrl: currentUrl.toString(),
      headers: response.headers,
      redirects,
      statusCode: response.status,
      truncated: body.truncated,
    };
  }

  throw new Error("Website scan ended before receiving an HTML response.");
}

function extractWebsiteCandidates(
  html: string,
  finalUrl: string,
  headers: Headers,
): ExtractedPage {
  const candidates: WebsiteCandidate[] = [];
  let scriptSourceCount = 0;
  let inlineScriptCount = 0;
  let embeddedResourceCount = 0;

  const scriptPattern = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  for (const match of html.matchAll(scriptPattern)) {
    const attributes = match[1] ?? "";
    const content = match[2] ?? "";
    const source = attributeValue(attributes, "src");
    if (source) {
      scriptSourceCount += 1;
      if (scriptSourceCount <= MAX_CANDIDATES_PER_KIND) {
        candidates.push({
          query: `script[src] #${scriptSourceCount}`,
          signal: "script-src",
          value: resolveResourceUrl(source, finalUrl),
        });
      }
    } else if (content.trim()) {
      inlineScriptCount += 1;
      if (inlineScriptCount <= MAX_CANDIDATES_PER_KIND) {
        candidates.push({
          query: `inline script #${inlineScriptCount}`,
          signal: "inline-script",
          value: content,
        });
      }
    }
  }

  const resourcePattern =
    /<(iframe|img|link|source|video|audio|form)\b([^>]*)>/gi;
  for (const match of html.matchAll(resourcePattern)) {
    const tag = (match[1] ?? "").toLowerCase();
    const attributes = match[2] ?? "";
    const attribute = tag === "link" ? "href" : tag === "form" ? "action" : "src";
    const resource = attributeValue(attributes, attribute);
    if (!resource) continue;
    embeddedResourceCount += 1;
    if (embeddedResourceCount <= MAX_CANDIDATES_PER_KIND) {
      candidates.push({
        query: `${tag}[${attribute}] #${embeddedResourceCount}`,
        signal: "embedded-resource",
        value: resolveResourceUrl(resource, finalUrl),
      });
    }
  }

  let metadataCount = 0;
  for (const match of html.matchAll(/<meta\b([^>]*)>/gi)) {
    const attributes = match[1] ?? "";
    const key =
      attributeValue(attributes, "name") ??
      attributeValue(attributes, "property");
    const content = attributeValue(attributes, "content");
    if (!key || !content) continue;
    metadataCount += 1;
    if (metadataCount > MAX_CANDIDATES_PER_KIND) break;
    candidates.push({
      query: `meta[${key.toLowerCase()}]`,
      signal: "metadata",
      value: `${key.toLowerCase()}: ${content}`,
    });
  }

  candidates.push({
    query: "initial document HTML",
    signal: "markup",
    value: html,
  });

  for (const [name, value] of headers.entries()) {
    if (!SAFE_HEADER_NAMES.has(name.toLowerCase())) continue;
    candidates.push({
      query: `response header ${name}`,
      signal: "header",
      value: `${name}: ${value}`,
    });
  }

  return {
    candidates,
    embeddedResourceCount,
    inlineScriptCount,
    pageTitle: extractPageTitle(html),
    scriptSourceCount,
  };
}

function addressesFromDns(results: DnsQueryResult[]): string[] {
  return [
    ...new Set(
      results.flatMap((query) =>
        query.records
          .filter((record) => record.type === "A" || record.type === "AAAA")
          .map((record) => record.data),
      ),
    ),
  ];
}

async function readBoundedBody(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<{ bytesRead: number; text: string; truncated: boolean }> {
  if (!body) return { bytesRead: 0, text: "", truncated: false };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let bytesRead = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const remaining = maxBytes - bytesRead;
      if (value.byteLength > remaining) {
        if (remaining > 0) chunks.push(value.slice(0, remaining));
        bytesRead = maxBytes;
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      bytesRead += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(bytesRead);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return {
    bytesRead,
    text: new TextDecoder("utf-8", { fatal: false }).decode(combined),
    truncated,
  };
}

function attributeValue(attributes: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(
    `\\b${escaped}\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>\\x60]+))`,
    "i",
  );
  const match = attributes.match(pattern);
  return match ? decodeHtmlEntities(match[1] ?? match[2] ?? match[3] ?? "") : null;
}

function resolveResourceUrl(value: string, baseUrl: string): string {
  try {
    return new URL(value, baseUrl).toString();
  } catch {
    return value;
  }
}

function extractPageTitle(html: string): string | null {
  const match = html.match(/<title\b[^>]*>([\s\S]*?)<\/title\s*>/i);
  if (!match) return null;
  const title = decodeHtmlEntities(match[1]).replace(/\s+/g, " ").trim();
  return title ? title.slice(0, 200) : null;
}

function decodeHtmlEntities(value: string): string {
  return value
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&#(\d+);/g, (_, code: string) =>
      String.fromCodePoint(Number(code)),
    )
    .replace(/&#x([0-9a-f]+);/gi, (_, code: string) =>
      String.fromCodePoint(Number.parseInt(code, 16)),
    );
}

function looksLikeHtml(value: string): boolean {
  return /<!doctype\s+html|<html\b|<head\b|<body\b/i.test(value.slice(0, 2_048));
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Website scan failed.";
}

class UnsupportedWebsiteResponseError extends Error {}
