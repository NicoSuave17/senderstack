import {
  inventoryUrlIdentity,
  normalizeInventoryUrl,
} from "./discovery";

export type ArchiveObservation = {
  firstSeenAt: number | null;
  lastSeenAt: number | null;
  source: "common-crawl" | "wayback-cdx";
  statusCode: number | null;
  url: string;
};

const WAYBACK_HOST = "web.archive.org";
const COMMON_CRAWL_HOST = "index.commoncrawl.org";
const MAX_ARCHIVE_RESULTS = 500;

export function buildWaybackCdxUrl(domain: string): string {
  const url = new URL("https://web.archive.org/cdx/search/cdx");
  url.searchParams.set("url", `${domain}/*`);
  url.searchParams.set("output", "json");
  url.searchParams.set("fl", "original,timestamp,statuscode");
  url.searchParams.set("filter", "statuscode:200");
  url.searchParams.set("collapse", "urlkey");
  url.searchParams.set("limit", String(MAX_ARCHIVE_RESULTS));
  return url.toString();
}

export function commonCrawlCatalogUrl(): string {
  return "https://index.commoncrawl.org/collinfo.json";
}

export function commonCrawlIndexQueryUrl(
  cdxApiUrl: string,
  domain: string,
): string | null {
  const safeApi = normalizeArchiveResourceUrl(cdxApiUrl);
  if (!safeApi || new URL(safeApi).pathname === "/collinfo.json") return null;
  const url = new URL(safeApi);
  url.searchParams.set("url", `${domain}/*`);
  url.searchParams.set("output", "json");
  url.searchParams.append("filter", "status:200");
  url.searchParams.append("filter", "mime:text/html");
  url.searchParams.set("collapse", "urlkey");
  url.searchParams.set("limit", String(MAX_ARCHIVE_RESULTS));
  return url.toString();
}

export function latestCommonCrawlIndexUrl(body: string): string | null {
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    return null;
  }
  if (!Array.isArray(payload)) return null;
  for (const entry of payload) {
    const value = objectValue(entry);
    const candidate = stringValue(value?.["cdx-api"]);
    const normalized = candidate ? normalizeArchiveResourceUrl(candidate) : null;
    if (normalized && new URL(normalized).pathname !== "/collinfo.json") {
      return normalized;
    }
  }
  return null;
}

export function parseWaybackCdx(
  body: string,
  domain: string,
  allowedHosts: readonly string[],
): ArchiveObservation[] {
  let payload: unknown;
  try {
    payload = JSON.parse(body);
  } catch {
    return [];
  }
  if (!Array.isArray(payload) || payload.length < 2) return [];
  const header = Array.isArray(payload[0]) ? payload[0].map(stringValue) : [];
  const originalIndex = header.indexOf("original");
  const timestampIndex = header.indexOf("timestamp");
  const statusIndex = header.indexOf("statuscode");
  return mergeArchiveObservations(
    payload.slice(1, MAX_ARCHIVE_RESULTS + 1).flatMap((entry) => {
      if (!Array.isArray(entry)) return [];
      const rawUrl = stringValue(entry[originalIndex >= 0 ? originalIndex : 0]);
      const normalized = rawUrl
        ? normalizeInventoryUrl(rawUrl, `https://${domain}/`, allowedHosts)
        : null;
      if (!normalized) return [];
      const timestamp = archiveTimestamp(
        stringValue(entry[timestampIndex >= 0 ? timestampIndex : 1]),
      );
      return [{
        firstSeenAt: timestamp,
        lastSeenAt: timestamp,
        source: "wayback-cdx" as const,
        statusCode: integerValue(entry[statusIndex >= 0 ? statusIndex : 2]),
        url: normalized,
      }];
    }),
  );
}

export function parseCommonCrawlIndex(
  body: string,
  domain: string,
  allowedHosts: readonly string[],
): ArchiveObservation[] {
  const observations: ArchiveObservation[] = [];
  for (const line of body.split(/\r?\n/).slice(0, MAX_ARCHIVE_RESULTS)) {
    if (!line.trim()) continue;
    let payload: unknown;
    try {
      payload = JSON.parse(line);
    } catch {
      continue;
    }
    const record = objectValue(payload);
    const rawUrl = stringValue(record?.url);
    const normalized = rawUrl
      ? normalizeInventoryUrl(rawUrl, `https://${domain}/`, allowedHosts)
      : null;
    if (!normalized) continue;
    const timestamp = archiveTimestamp(stringValue(record?.timestamp));
    observations.push({
      firstSeenAt: timestamp,
      lastSeenAt: timestamp,
      source: "common-crawl",
      statusCode: integerValue(record?.status),
      url: normalized,
    });
  }
  return mergeArchiveObservations(observations);
}

export function normalizeArchiveResourceUrl(value: string): string | null {
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" ||
      url.username ||
      url.password ||
      (url.port && url.port !== "443")
    ) {
      return null;
    }
    const host = url.hostname.toLowerCase();
    const wayback = host === WAYBACK_HOST && url.pathname === "/cdx/search/cdx";
    const commonCrawl = host === COMMON_CRAWL_HOST && (
      url.pathname === "/collinfo.json" ||
      /^\/CC-MAIN-\d{4}-\d{2}-index$/.test(url.pathname)
    );
    if (!wayback && !commonCrawl) return null;
    url.hash = "";
    url.hostname = host;
    return url.toString();
  } catch {
    return null;
  }
}

function mergeArchiveObservations(
  observations: ArchiveObservation[],
): ArchiveObservation[] {
  const merged = new Map<string, ArchiveObservation>();
  for (const observation of observations) {
    const key = inventoryUrlIdentity(observation.url);
    const current = merged.get(key);
    if (!current) {
      merged.set(key, observation);
      continue;
    }
    current.firstSeenAt = earliest(current.firstSeenAt, observation.firstSeenAt);
    current.lastSeenAt = latest(current.lastSeenAt, observation.lastSeenAt);
    current.statusCode ??= observation.statusCode;
  }
  return [...merged.values()];
}

function archiveTimestamp(value: string | null): number | null {
  if (!value || !/^\d{14}$/.test(value)) return null;
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(4, 6));
  const day = Number(value.slice(6, 8));
  const hour = Number(value.slice(8, 10));
  const minute = Number(value.slice(10, 12));
  const second = Number(value.slice(12, 14));
  const timestamp = Date.UTC(year, month - 1, day, hour, minute, second);
  if (!Number.isFinite(timestamp)) return null;
  const parsed = new Date(timestamp);
  return parsed.getUTCFullYear() === year &&
    parsed.getUTCMonth() === month - 1 &&
    parsed.getUTCDate() === day &&
    parsed.getUTCHours() === hour &&
    parsed.getUTCMinutes() === minute &&
    parsed.getUTCSeconds() === second
    ? timestamp
    : null;
}

function earliest(left: number | null, right: number | null): number | null {
  if (left === null) return right;
  if (right === null) return left;
  return Math.min(left, right);
}

function latest(left: number | null, right: number | null): number | null {
  if (left === null) return right;
  if (right === null) return left;
  return Math.max(left, right);
}

function objectValue(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function stringValue(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function integerValue(value: unknown): number | null {
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isInteger(parsed) ? parsed : null;
}
