import type { Soft404Baseline } from "./types";

export async function buildSoft404Baseline(
  body: string,
  statusCode: number,
): Promise<Soft404Baseline> {
  return {
    bodyHash: await soft404Hash(body),
    bodyLength: normalizedBody(body).length,
    statusCode,
    title: extractTitle(body),
  };
}

export async function resemblesSoft404(
  body: string,
  title: string | null,
  baseline: Soft404Baseline,
): Promise<boolean> {
  const normalized = normalizedBody(body);
  const sameHash = (await soft404Hash(body)) === baseline.bodyHash;
  const lengthDelta = Math.abs(normalized.length - baseline.bodyLength);
  const nearLength = lengthDelta <= Math.max(40, baseline.bodyLength * 0.015);
  return sameHash || Boolean(
    baseline.statusCode >= 200 &&
      baseline.statusCode < 400 &&
      title &&
      baseline.title &&
      title.toLowerCase() === baseline.title.toLowerCase() &&
      nearLength,
  );
}

async function soft404Hash(body: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(normalizedBody(body)),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function normalizedBody(body: string): string {
  return body
    .replace(/senderstack-not-found-[a-f0-9-]+(?:\.html)?/gi, "{missing-path}")
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\b\d{10,}\b/g, "{number}")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 250_000);
}

function extractTitle(body: string): string | null {
  const value = body
    .match(/<title\b[^>]*>([\s\S]*?)<\/title>/i)?.[1]
    ?.replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 300);
  return value || null;
}
