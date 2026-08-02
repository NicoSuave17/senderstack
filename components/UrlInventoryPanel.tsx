"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type {
  UrlInventoryRecord,
  UrlInventoryResponse,
  UrlInventoryState,
} from "@/lib/url-inventory/types";

type ViewId = "all" | "blocked" | "discovered" | "historical" | "live" | "redirects" | "stale";

const EMPTY: UrlInventoryResponse = {
  coverage: null,
  records: [],
  session: null,
};

const VIEWS: Array<{
  id: ViewId;
  label: string;
  states: UrlInventoryState[] | null;
}> = [
  { id: "all", label: "All paths", states: null },
  { id: "live", label: "Confirmed live", states: ["live"] },
  { id: "redirects", label: "Redirects", states: ["redirect"] },
  {
    id: "blocked",
    label: "Blocked or protected",
    states: ["auth-required", "blocked", "robots-blocked"],
  },
  { id: "historical", label: "Historical only", states: ["historical-only"] },
  {
    id: "discovered",
    label: "Not yet verified",
    states: ["discovered", "route-pattern"],
  },
  {
    id: "stale",
    label: "Missing or failed",
    states: ["error", "not-found", "soft-404"],
  },
];

export function UrlInventoryPanel({ domain }: { domain: string }) {
  const [data, setData] = useState<UrlInventoryResponse>(EMPTY);
  const [view, setView] = useState<ViewId>("all");
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cancelled = useRef(false);

  useEffect(() => {
    cancelled.current = false;
    void loadInventory(domain, setData, setError, setLoading);
    return () => {
      cancelled.current = true;
    };
  }, [domain]);

  const selectedView = VIEWS.find((item) => item.id === view) ?? VIEWS[0];
  const records = useMemo(
    () =>
      selectedView.states
        ? data.records.filter((record) => selectedView.states?.includes(record.state))
        : data.records,
    [data.records, selectedView],
  );
  const visible = records.slice(0, 250);
  const resumable = data.session?.status === "running";
  const batchBusy = data.session?.status === "advancing";

  const start = async () => {
    setRunning(true);
    setError(null);
    try {
      const response = await mutate({
        action: "start",
        domain,
        maxDepth: 6,
        maxPages: 500,
      });
      if (cancelled.current) return;
      setData(response);
      if (response.session && isActive(response.session.status)) {
        await drive(response.session.crawlId);
      }
    } catch (caught) {
      if (!cancelled.current) setError(errorMessage(caught));
    } finally {
      if (!cancelled.current) setRunning(false);
    }
  };

  const drive = async (crawlId: string) => {
    setRunning(true);
    setError(null);
    try {
      let current = data;
      do {
        current = await mutate({ action: "advance", crawlId });
        if (cancelled.current) return;
        setData(current);
      } while (current.session && current.session.status === "running");
    } catch (caught) {
      if (!cancelled.current) setError(errorMessage(caught));
    } finally {
      if (!cancelled.current) setRunning(false);
    }
  };

  return (
    <section className="url-inventory" aria-label="Deep URL inventory">
      <div className="url-inventory-heading">
        <div>
          <span className="eyebrow">Separate deep crawl</span>
          <h5>Public page and path inventory</h5>
          <p>
            Recursively follows public sitemaps and same-site links, checks route
            manifests, respects robots.txt, verifies responses, and keeps dates
            and discovery evidence. It cannot prove hidden, unlinked, or private
            routes do not exist.
          </p>
        </div>
        <div className="url-inventory-actions">
          {data.records.length > 0 ? (
            <>
              <button onClick={() => exportJson(domain, data)} type="button">
                Export JSON
              </button>
              <button onClick={() => exportCsv(domain, data.records)} type="button">
                Export CSV
              </button>
            </>
          ) : null}
          <button
            className="url-inventory-primary"
            disabled={running || loading || batchBusy}
            onClick={
              resumable && data.session
                ? () => void drive(data.session!.crawlId)
                : () => void start()
            }
            type="button"
          >
            {running
              ? "Discovering…"
              : batchBusy
                ? "Batch in progress"
              : resumable
                ? "Resume discovery"
                : data.session
                  ? "Run a fresh crawl"
                  : "Build URL inventory"}
          </button>
        </div>
      </div>

      {loading ? (
        <p className="url-inventory-note">Loading saved URL evidence…</p>
      ) : null}
      {error ? <p className="url-inventory-error">{error}</p> : null}

      {data.session && data.coverage ? (
        <>
          <div className="url-coverage-grid">
            <CoverageStat label="URLs discovered" value={data.coverage.urlsDiscovered} />
            <CoverageStat
              label="Pages checked"
              value={`${data.coverage.pagesProcessed}/${data.coverage.maxPages}`}
            />
            <CoverageStat
              label="Sitemaps parsed"
              value={data.coverage.sitemapDocumentsProcessed}
            />
            <CoverageStat label="Still queued" value={data.coverage.frontierRemaining} />
            <CoverageStat
              label="Coverage"
              value={coverageLabel(data)}
            />
          </div>
          <div className="url-coverage-context">
            <span className={`url-crawl-status url-crawl-status-${data.session.status}`}>
              {statusLabel(data.session.status)}
            </span>
            <span>
              Started {formatDateTime(data.session.startedAt)} · Last activity{" "}
              {formatDateTime(data.session.updatedAt)}
            </span>
            <span>
              Depth limit {data.coverage.maxDepth} · Direct public HTTPS only · No
              paid rendered crawl
            </span>
          </div>
          {data.coverage.limitReason ? (
            <p className="url-inventory-note">{data.coverage.limitReason}</p>
          ) : null}
          {data.session.error ? (
            <p className="url-inventory-error">Last batch: {data.session.error}</p>
          ) : null}
        </>
      ) : null}

      {data.records.length > 0 ? (
        <>
          <div className="url-inventory-tabs" aria-label="Filter URL inventory">
            {VIEWS.map((item) => {
              const count = item.states
                ? data.records.filter((record) => item.states?.includes(record.state)).length
                : data.records.length;
              return (
                <button
                  aria-pressed={view === item.id}
                  className={view === item.id ? "url-inventory-tab-active" : ""}
                  key={item.id}
                  onClick={() => setView(item.id)}
                  type="button"
                >
                  <span>{item.label}</span>
                  <strong>{count}</strong>
                </button>
              );
            })}
          </div>
          <div className="url-record-list">
            {visible.map((record) => (
              <UrlRecord key={record.url} record={record} />
            ))}
          </div>
          {records.length > visible.length ? (
            <p className="url-inventory-note">
              Showing 250 of {records.length} matching records. Export JSON or CSV
              for the complete saved inventory.
            </p>
          ) : null}
        </>
      ) : !loading ? (
        <p className="empty-finding">
          No deep URL inventory has been built. The ordinary domain scan keeps a
          small website sample; start this separate crawl when page coverage is
          needed.
        </p>
      ) : null}
    </section>
  );
}

function UrlRecord({ record }: { record: UrlInventoryRecord }) {
  return (
    <article className="url-record">
      <div className="url-record-main">
        <div>
          <span className={`url-state url-state-${record.state}`}>
            {recordStateLabel(record.state)}
          </span>
          {record.statusCode !== null ? <span>HTTP {record.statusCode}</span> : null}
          <span>depth {record.crawlDepth}</span>
        </div>
        <a href={record.url} rel="noreferrer" target="_blank">
          {record.normalizedPath}
        </a>
        {record.title ? <strong>{record.title}</strong> : null}
        {record.redirectUrl ? (
          <span>Redirects to {record.redirectUrl}</span>
        ) : null}
        {record.canonicalUrl && record.canonicalUrl !== record.url ? (
          <span>Canonical: {record.canonicalUrl}</span>
        ) : null}
      </div>
      <div className="url-record-evidence">
        <span>{record.discoverySources.map(sourceLabel).join(" · ")}</span>
        <small>
          First seen {formatDate(record.firstSeenAt)} · Last seen{" "}
          {formatDate(record.lastSeenAt)}
        </small>
        <small>
          {record.lastCheckedAt
            ? `Checked ${formatDateTime(record.lastCheckedAt)}`
            : "Not directly checked"}
        </small>
      </div>
    </article>
  );
}

function CoverageStat({ label, value }: { label: string; value: number | string }) {
  return (
    <div>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

async function loadInventory(
  domain: string,
  setData: (value: UrlInventoryResponse) => void,
  setError: (value: string | null) => void,
  setLoading: (value: boolean) => void,
): Promise<void> {
  setLoading(true);
  setError(null);
  try {
    const response = await fetch(`/api/url-inventory?domain=${encodeURIComponent(domain)}`, {
      cache: "no-store",
    });
    const payload = (await response.json()) as UrlInventoryResponse & { error?: string };
    if (!response.ok) throw new Error(payload.error ?? "URL inventory could not be loaded.");
    setData(payload);
  } catch (caught) {
    setError(errorMessage(caught));
  } finally {
    setLoading(false);
  }
}

async function mutate(body: object): Promise<UrlInventoryResponse> {
  const response = await fetch("/api/url-inventory", {
    body: JSON.stringify(body),
    headers: { "content-type": "application/json" },
    method: "POST",
  });
  const payload = (await response.json()) as UrlInventoryResponse & { error?: string };
  if (!response.ok) throw new Error(payload.error ?? "URL discovery could not continue.");
  return payload;
}

function exportJson(domain: string, data: UrlInventoryResponse): void {
  download(
    `${safeName(domain)}-url-inventory.json`,
    JSON.stringify({ exportedAt: new Date().toISOString(), ...data }, null, 2),
    "application/json",
  );
}

function exportCsv(domain: string, records: UrlInventoryRecord[]): void {
  const header = [
    "url",
    "normalized_path",
    "state",
    "http_status",
    "content_type",
    "title",
    "canonical_url",
    "redirect_url",
    "discovery_sources",
    "discovered_from",
    "crawl_depth",
    "confidence",
    "historical",
    "first_seen_at",
    "last_seen_at",
    "last_checked_at",
  ];
  const rows = records.map((record) => [
    record.url,
    record.normalizedPath,
    record.state,
    record.statusCode,
    record.contentType,
    record.title,
    record.canonicalUrl,
    record.redirectUrl,
    record.discoverySources.join("|"),
    record.discoveredFrom,
    record.crawlDepth,
    record.confidence,
    record.historical,
    record.firstSeenAt,
    record.lastSeenAt,
    record.lastCheckedAt,
  ]);
  download(
    `${safeName(domain)}-url-inventory.csv`,
    [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\n"),
    "text/csv;charset=utf-8",
  );
}

function download(name: string, value: string, type: string): void {
  const url = URL.createObjectURL(new Blob([value], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function csvCell(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  return `"${text.replaceAll('"', '""')}"`;
}

function safeName(value: string): string {
  return value.replace(/[^a-z0-9.-]+/gi, "-").replace(/^-+|-+$/g, "");
}

function coverageLabel(data: UrlInventoryResponse): string {
  if (data.session?.status === "limit-reached") return "Limit reached";
  if (data.coverage?.sourceExhausted) return "Known sources exhausted";
  if (data.session?.status === "failed") return "Failed";
  return "In progress";
}

function statusLabel(value: NonNullable<UrlInventoryResponse["session"]>["status"]): string {
  const labels = {
    advancing: "Processing batch",
    complete: "Known sources exhausted",
    failed: "Failed",
    "limit-reached": "Safety limit reached",
    running: "Ready to continue",
  } as const;
  return labels[value];
}

function recordStateLabel(value: UrlInventoryState): string {
  return {
    "auth-required": "Authentication required",
    blocked: "Request blocked",
    discovered: "Discovered, unverified",
    error: "Request failed",
    "historical-only": "Historical only",
    live: "Confirmed live",
    "not-found": "Not found",
    redirect: "Redirect",
    "robots-blocked": "Excluded by robots.txt",
    "route-pattern": "Route pattern",
    "soft-404": "Soft 404",
  }[value];
}

function sourceLabel(value: UrlInventoryRecord["discoverySources"][number]): string {
  return value.replaceAll("-", " ");
}

function isActive(status: string): boolean {
  return status === "running";
}

function formatDate(value: string): string {
  return new Intl.DateTimeFormat("en", { dateStyle: "medium" }).format(new Date(value));
}

function formatDateTime(value: string): string {
  return new Intl.DateTimeFormat("en", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(value));
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "URL inventory request failed.";
}
