import { z } from "zod";
import type { DnsClient } from "@/lib/recon/dns";
import { isPublicAddress } from "@/lib/web/safe-fetch";
import type { EmailProviderType } from "./types";

export class EmailInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EmailInputError";
  }
}

const EMAIL_SCHEMA = z
  .string()
  .min(5, "Enter an email address to look up.")
  .email("That does not look like a valid email address.")
  .max(254, "Email addresses must be 254 characters or fewer.");

const KNOWN_PROVIDERS: Record<string, EmailProviderType> = {
  "gmail.com": "gmail",
  "googlemail.com": "gmail",
  "hotmail.com": "microsoft",
  "live.com": "microsoft",
  "outlook.com": "microsoft",
  "msn.com": "microsoft",
  "yahoo.com": "yahoo",
  "yahoo.co.uk": "yahoo",
  "yahoo.fr": "yahoo",
  "yahoo.de": "yahoo",
  "proton.me": "proton",
  "protonmail.com": "proton",
  "pm.me": "proton",
  "icloud.com": "apple",
  "me.com": "apple",
  "mac.com": "apple",
};

const GOOGLE_MX_SUFFIX = "google.com";
const GOOGLE_MX_MARKERS = ["aspmx.l.google.com", "googlemail.com"];

export type EmailNormalization = {
  email: string;
  domain: string;
  providerType: EmailProviderType;
  gravatarMd5: string;
};

export function normalizeEmailInput(input: string): string {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) {
    throw new EmailInputError("Enter an email address to look up.");
  }
  const parsed = EMAIL_SCHEMA.safeParse(trimmed);
  if (!parsed.success) {
    throw new EmailInputError(
      parsed.error.issues[0]?.message ??
        "That does not look like a valid email address.",
    );
  }
  return parsed.data;
}

export function extractEmailDomain(email: string): string {
  const atIndex = email.lastIndexOf("@");
  if (atIndex < 0 || atIndex === email.length - 1) {
    throw new EmailInputError("Could not extract a domain from the email.");
  }
  return email.slice(atIndex + 1);
}

export async function detectProviderType(
  domain: string,
  dnsClient: DnsClient,
): Promise<EmailProviderType> {
  const known = KNOWN_PROVIDERS[domain];
  if (known) return known;

  const mxResult = await dnsClient.queryOptional(domain, "MX");
  for (const record of mxResult.records) {
    const data = record.data.toLowerCase();
    for (const marker of GOOGLE_MX_MARKERS) {
      if (data.includes(marker) || data.endsWith(GOOGLE_MX_SUFFIX)) {
        return "google-workspace";
      }
    }
  }

  return "other";
}

export async function assertPublicEmailDomain(
  domain: string,
  dnsClient: DnsClient,
): Promise<void> {
  if (KNOWN_PROVIDERS[domain]) return;

  const aResult = await dnsClient.queryOptional(domain, "A");
  const aaaaResult = await dnsClient.queryOptional(domain, "AAAA");
  const addresses = [
    ...aResult.records.map((r) => r.data),
    ...aaaaResult.records.map((r) => r.data),
  ];

  if (addresses.length === 0) return;

  if (addresses.some((address) => !isPublicAddress(address))) {
    throw new EmailInputError(
      "The email domain resolves to a private or reserved network address.",
    );
  }
}

export async function computeGravatarMd5(email: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(email.toLowerCase().trim());
  const hashBuffer = await md5Digest(data);
  return toHex(hashBuffer);
}

export async function normalizeEmail(
  input: string,
  dnsClient: DnsClient,
): Promise<EmailNormalization> {
  const email = normalizeEmailInput(input);
  const domain = extractEmailDomain(email);
  await assertPublicEmailDomain(domain, dnsClient);
  const providerType = await detectProviderType(domain, dnsClient);
  const gravatarMd5 = await computeGravatarMd5(email);
  return { domain, email, gravatarMd5, providerType };
}

// --- MD5 implementation (Web Crypto does not support MD5) ---

async function md5Digest(data: Uint8Array): Promise<Uint8Array> {
  return md5(data);
}

// Per-round shift amounts.
const S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5,
  9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11,
  16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15,
  21,
];

// Sine-derived constants (unsigned 32-bit).
const K = [
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a,
  0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
  0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
  0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
  0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
  0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
  0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
  0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
  0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

function md5(data: Uint8Array): Uint8Array {
  const msg = new Uint8Array(data);
  const len = msg.length;

  // Pad: append 0x80, then zeros, then 64-bit little-endian bit length.
  const padded = new Uint8Array(((len + 8) >>> 6) * 64 + 64);
  padded.set(msg);
  padded[len] = 0x80;
  const bits = len * 8;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, bits >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(bits / 0x100000000), true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  for (let off = 0; off < padded.length; off += 64) {
    const M = new Uint32Array(16);
    for (let i = 0; i < 16; i++) {
      M[i] = view.getUint32(off + i * 4, true);
    }

    let A = a0,
      B = b0,
      C = c0,
      D = d0;

    for (let i = 0; i < 64; i++) {
      let F: number;
      let g: number;

      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) & 15;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) & 15;
      }

      F = (F + A + K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      B = (B + rotl(F, S[i])) >>> 0;
    }

    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, a0, true);
  ov.setUint32(4, b0, true);
  ov.setUint32(8, c0, true);
  ov.setUint32(12, d0, true);
  return out;
}

function rotl(x: number, n: number): number {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function toHex(bytes: Uint8Array): string {
  const hex = "0123456789abcdef";
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += hex[(bytes[i] >> 4) & 0x0f];
    s += hex[bytes[i] & 0x0f];
  }
  return s;
}
