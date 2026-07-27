import { normalizeDomainInput } from "@/lib/domain";

const DEFAULT_MAX_BYTES = 1_000_000;
const DEFAULT_MAX_REDIRECTS = 3;
const DEFAULT_TIMEOUT_MS = 8_000;

export type PublicFetchOptions = {
  fetcher?: typeof fetch;
  headers?: HeadersInit;
  maxBytes?: number;
  maxRedirects?: number;
  method?: "GET" | "HEAD";
  resolveAddresses: (hostname: string) => Promise<string[]>;
  timeoutMs?: number;
};

export type PublicFetchResult = {
  body: Uint8Array;
  finalUrl: string;
  headers: Headers;
  redirects: string[];
  statusCode: number;
  truncated: boolean;
};

export class UnsafePublicTargetError extends Error {}

export async function safeFetchPublic(
  requestedUrl: string,
  options: PublicFetchOptions,
): Promise<PublicFetchResult> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const method = options.method ?? "GET";
  let currentUrl = parseSafeHttpsUrl(requestedUrl);
  const redirects: string[] = [];

  await assertPublicHost(currentUrl.hostname, options.resolveAddresses);

  for (let redirectCount = 0; redirectCount <= maxRedirects; redirectCount += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response: Response;
    try {
      response = await (options.fetcher ?? fetch)(currentUrl, {
        headers: {
          "user-agent": "SenderStack Public Intelligence/2.0",
          ...options.headers,
        },
        method,
        redirect: "manual",
        signal: controller.signal,
      });
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Public request timed out after ${timeoutMs} ms.`);
      }
      throw new Error("The public HTTPS resource could not be reached.");
    } finally {
      clearTimeout(timer);
    }

    if (isRedirect(response.status)) {
      const location = response.headers.get("location");
      await response.body?.cancel();
      if (!location) throw new Error("Redirect response had no destination.");
      if (redirectCount === maxRedirects) {
        throw new Error(`Resource exceeded the ${maxRedirects}-redirect limit.`);
      }
      const nextUrl = parseSafeHttpsUrl(new URL(location, currentUrl).toString());
      await assertPublicHost(nextUrl.hostname, options.resolveAddresses);
      redirects.push(nextUrl.toString());
      currentUrl = nextUrl;
      continue;
    }

    const declaredLength = Number(response.headers.get("content-length") ?? "0");
    if (
      method !== "HEAD" &&
      Number.isFinite(declaredLength) &&
      declaredLength > maxBytes
    ) {
      await response.body?.cancel();
      throw new Error(`Resource exceeds the ${maxBytes}-byte safety limit.`);
    }

    const bounded = method === "HEAD"
      ? { bytes: new Uint8Array(), truncated: false }
      : await readBoundedBody(response.body, maxBytes);
    return {
      body: bounded.bytes,
      finalUrl: currentUrl.toString(),
      headers: response.headers,
      redirects,
      statusCode: response.status,
      truncated: bounded.truncated,
    };
  }

  throw new Error("Public request ended without a response.");
}

export async function assertPublicHost(
  hostname: string,
  resolveAddresses: (hostname: string) => Promise<string[]>,
): Promise<void> {
  let normalized: string;
  try {
    normalized = normalizeDomainInput(hostname);
  } catch {
    throw new UnsafePublicTargetError(
      "Target was blocked because it is not a public domain name.",
    );
  }
  if (normalized !== hostname.toLowerCase().replace(/\.$/, "")) {
    throw new UnsafePublicTargetError(
      "Target was blocked because its hostname could not be normalized safely.",
    );
  }

  const addresses = await resolveAddresses(normalized);
  if (addresses.length === 0) {
    throw new Error("Public host has no A or AAAA address.");
  }
  if (addresses.some((address) => !isPublicAddress(address))) {
    throw new UnsafePublicTargetError(
      "Target resolves to a private, local, or reserved network address.",
    );
  }
}

export function isPublicAddress(address: string): boolean {
  if (address.includes(":")) return isPublicIpv6(address);
  const octets = address.split(".").map(Number);
  if (
    octets.length !== 4 ||
    octets.some(
      (octet) => !Number.isInteger(octet) || octet < 0 || octet > 255,
    )
  ) {
    return false;
  }
  const [a, b, c] = octets;
  return !(
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

export function decodeBody(body: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(body);
}

function isPublicIpv6(address: string): boolean {
  const value = ipv6ToBigInt(address);
  if (value === null || value === BigInt(0) || value === BigInt(1)) return false;
  if (
    inIpv6Prefix(value, "fc00", 7) ||
    inIpv6Prefix(value, "fe80", 10) ||
    inIpv6Prefix(value, "fec0", 10) ||
    inIpv6Prefix(value, "ff00", 8) ||
    inIpv6Prefix(value, "2001:db8", 32) ||
    inIpv6Prefix(value, "2001:0000", 32) ||
    inIpv6Prefix(value, "2002", 16)
  ) {
    return false;
  }
  const upper96 = value >> BigInt(32);
  if (upper96 === BigInt(0)) return false;
  if (upper96 === BigInt("0xffff")) {
    const ipv4 = Number(value & BigInt("0xffffffff"));
    return isPublicAddress(
      [
        (ipv4 >>> 24) & 255,
        (ipv4 >>> 16) & 255,
        (ipv4 >>> 8) & 255,
        ipv4 & 255,
      ].join("."),
    );
  }
  return true;
}

function ipv6ToBigInt(address: string): bigint | null {
  let normalized = address.toLowerCase();
  const embeddedIpv4 = normalized.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (embeddedIpv4) {
    const octets = embeddedIpv4[1].split(".").map(Number);
    if (
      octets.length !== 4 ||
      octets.some(
        (octet) => !Number.isInteger(octet) || octet < 0 || octet > 255,
      )
    ) {
      return null;
    }
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = normalized.replace(embeddedIpv4[1], `${high}:${low}`);
  }
  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
  const groups = [
    ...left,
    ...Array.from({ length: missing }, () => "0"),
    ...right,
  ];
  if (groups.length !== 8) return null;
  let result = BigInt(0);
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    result = (result << BigInt(16)) | BigInt(`0x${group}`);
  }
  return result;
}

function inIpv6Prefix(value: bigint, prefix: string, bits: number): boolean {
  const base = ipv6ToBigInt(prefix.includes("::") ? prefix : `${prefix}::`);
  if (base === null) return false;
  const shift = BigInt(128 - bits);
  return value >> shift === base >> shift;
}

async function readBoundedBody(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  if (!body) return { bytes: new Uint8Array(), truncated: false };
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
  return { bytes: combined, truncated };
}

function parseSafeHttpsUrl(value: string): URL {
  const url = new URL(value);
  if (
    url.protocol !== "https:" ||
    (url.port && url.port !== "443") ||
    url.username ||
    url.password
  ) {
    throw new UnsafePublicTargetError(
      "Only credential-free HTTPS URLs on the default port are allowed.",
    );
  }
  return url;
}

function isRedirect(status: number): boolean {
  return status >= 300 && status < 400;
}
