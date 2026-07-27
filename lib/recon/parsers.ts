import type { ParsedSpfTerm } from "@/lib/spf/parser";
import type { DkimFinding, DmarcReport, SpfPosture } from "./types";
import { DKIM_SELECTOR_PROVIDERS } from "./catalog";

export function parseMxHost(value: string): {
  host: string;
  priority: number | null;
} {
  const [first, ...rest] = value.trim().split(/\s+/);
  const priority = /^\d+$/.test(first) ? Number(first) : null;
  const host = (priority === null ? value : rest.join(" "))
    .trim()
    .replace(/\.$/, "")
    .toLowerCase();
  return { host, priority };
}

export function parseSrv(value: string): {
  port: number | null;
  priority: number | null;
  target: string;
  weight: number | null;
} {
  const [priority, weight, port, ...target] = value.trim().split(/\s+/);
  return {
    port: numericOrNull(port),
    priority: numericOrNull(priority),
    target: target.join(" ").replace(/\.$/, "").toLowerCase(),
    weight: numericOrNull(weight),
  };
}

export function parseTagRecord(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(";")) {
    const index = part.indexOf("=");
    if (index < 1) continue;
    tags[part.slice(0, index).trim().toLowerCase()] = part
      .slice(index + 1)
      .trim();
  }
  return tags;
}

export function parseDmarc(records: string[]): DmarcReport {
  const record =
    records.find((value) => /^v=DMARC1(?:\s*;|$)/i.test(value)) ?? null;
  if (!record) {
    return {
      adkim: "relaxed",
      aspf: "relaxed",
      enabled: false,
      fo: [],
      np: null,
      pct: 100,
      policy: null,
      record: null,
      rua: [],
      ruf: [],
      security: "missing",
      subdomainPolicy: null,
    };
  }

  const tags = parseTagRecord(record);
  const policy = dmarcPolicy(tags.p);
  const subdomainPolicy = dmarcPolicy(tags.sp) ?? policy;
  const pctValue = Number(tags.pct ?? "100");
  const pct =
    Number.isFinite(pctValue) && pctValue >= 0 && pctValue <= 100
      ? pctValue
      : 100;

  return {
    adkim: tags.adkim?.toLowerCase() === "s" ? "strict" : "relaxed",
    aspf: tags.aspf?.toLowerCase() === "s" ? "strict" : "relaxed",
    enabled: true,
    fo: csv(tags.fo),
    np: tags.np ?? null,
    pct,
    policy,
    record,
    rua: csv(tags.rua).map(stripMailto),
    ruf: csv(tags.ruf).map(stripMailto),
    security:
      policy === "reject" && pct === 100
        ? "strict"
        : (policy === "reject" || policy === "quarantine") && pct > 0
          ? "moderate"
          : "monitoring",
    subdomainPolicy,
  };
}

export function parseDkimFinding(
  selector: string,
  query: string,
  values: string[],
): DkimFinding | null {
  const record =
    values.find((value) => /^v=DKIM1(?:\s*;|$)/i.test(value)) ??
    values.find((value) => /(?:^|;)\s*(?:k|p)=/i.test(value)) ??
    null;
  const cname = values.find(
    (value) => !value.includes("=") && value.includes("."),
  );
  if (!record && !cname) return null;

  const tags = record ? parseTagRecord(record) : {};
  const publicKey = tags.p || null;
  const revoked =
    record !== null &&
    Object.prototype.hasOwnProperty.call(tags, "p") &&
    tags.p === "";
  return {
    flags: csv(tags.t),
    granularity: tags.g ?? null,
    hashAlgorithms: colonList(tags.h),
    keyLength: publicKey ? estimateDkimKeyBits(publicKey) : null,
    keyType: tags.k || "rsa",
    notes: tags.n ?? null,
    provider: DKIM_SELECTOR_PROVIDERS[selector]?.name ?? null,
    publicKey,
    query,
    revoked,
    selector,
    serviceType: tags.s ?? null,
    value: record ?? (cname as string),
  };
}

export function deriveSpfPosture(
  terms: ParsedSpfTerm[] | undefined,
): SpfPosture {
  const all = terms?.find((term) => term.kind === "all");
  return {
    a: valuesFor(terms, "a"),
    allPolicy: !all
      ? "missing"
      : all.qualifier === "-"
        ? "hardfail"
        : all.qualifier === "~"
          ? "softfail"
          : all.qualifier === "?"
            ? "neutral"
            : "allow_all",
    exists: valuesFor(terms, "exists"),
    ip4: valuesFor(terms, "ip4"),
    ip6: valuesFor(terms, "ip6"),
    mx: valuesFor(terms, "mx"),
    ptr: Boolean(terms?.some((term) => term.kind === "ptr")),
    redirect:
      terms?.find((term) => term.kind === "redirect")?.value ?? null,
  };
}

export function caaIssuer(value: string): string {
  const quoted = value.match(/"([^"]+)"/)?.[1];
  if (quoted) return quoted.toLowerCase().replace(/\.$/, "");
  const parts = value.trim().split(/\s+/);
  return (parts.at(-1) ?? value)
    .replace(/^["']|["']$/g, "")
    .toLowerCase()
    .replace(/\.$/, "");
}

function valuesFor(
  terms: ParsedSpfTerm[] | undefined,
  kind: ParsedSpfTerm["kind"],
): string[] {
  return (
    terms
      ?.filter((term) => term.kind === kind)
      .map((term) => term.value)
      .filter((value): value is string => Boolean(value)) ?? []
  );
}

function dmarcPolicy(
  value: string | undefined,
): "none" | "quarantine" | "reject" | null {
  const normalized = value?.toLowerCase();
  return normalized === "none" ||
    normalized === "quarantine" ||
    normalized === "reject"
    ? normalized
    : null;
}

function csv(value: string | undefined): string[] {
  return value
    ? value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean)
    : [];
}

function colonList(value: string | undefined): string[] {
  return value
    ? value
        .split(":")
        .map((item) => item.trim())
        .filter(Boolean)
    : [];
}

function stripMailto(value: string): string {
  return value.replace(/^mailto:/i, "");
}

function numericOrNull(value: string | undefined): number | null {
  if (!value || !/^\d+$/.test(value)) return null;
  return Number(value);
}

function estimateDkimKeyBits(publicKey: string): number | null {
  const normalized = publicKey.replace(/\s+/g, "");
  if (!normalized) return 0;
  try {
    const decodedLength =
      typeof atob === "function"
        ? atob(normalized).length
        : Math.floor((normalized.length * 3) / 4);
    const estimated = decodedLength * 8;
    if (estimated >= 1800) return 2048;
    if (estimated >= 900) return 1024;
    if (estimated >= 400) return 512;
    return estimated;
  } catch {
    return null;
  }
}
