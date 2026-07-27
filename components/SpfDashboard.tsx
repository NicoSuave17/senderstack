"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type {
  DomainInventoryItem,
  InventoryResponse,
} from "@/lib/inventory";

const EMPTY_INVENTORY: InventoryResponse = {
  domains: [],
  summary: {
    domainCount: 0,
    healthyCount: 0,
    toolCount: 0,
    warningCount: 0,
  },
};

type Notice = {
  kind: "error" | "success";
  text: string;
};

export function SpfDashboard() {
  const [inventory, setInventory] =
    useState<InventoryResponse>(EMPTY_INVENTORY);
  const [domainInput, setDomainInput] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [checkingDomain, setCheckingDomain] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);

  const refreshInventory = useCallback(async () => {
    const nextInventory = await fetchInventory();
    setInventory(nextInventory);
  }, []);

  useEffect(() => {
    let cancelled = false;
    void fetchInventory()
      .then((nextInventory) => {
        if (!cancelled) setInventory(nextInventory);
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setNotice({
            kind: "error",
            text:
              error instanceof Error
                ? error.message
                : "Could not load the domain inventory.",
          });
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const filteredDomains = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return inventory.domains;
    return inventory.domains.filter(
      (domain) =>
        domain.name.includes(query) ||
        domain.tools.some((tool) => tool.name.toLowerCase().includes(query)),
    );
  }, [inventory.domains, search]);

  async function checkDomain(value: string) {
    const submitted = value.trim();
    if (!submitted || checkingDomain) return;

    setNotice(null);
    setCheckingDomain(submitted);
    try {
      const response = await fetch("/api/domains", {
        body: JSON.stringify({ domain: submitted }),
        headers: { "content-type": "application/json" },
        method: "POST",
      });
      const payload = (await response.json()) as {
        domain?: DomainInventoryItem;
        error?: string;
      };

      if (!response.ok || !payload.domain) {
        throw new Error(payload.error ?? "The SPF check could not be completed.");
      }

      await refreshInventory();
      setDomainInput("");
      const checked = payload.domain;
      setNotice({
        kind:
          checked.status === "error" || checked.status === "no_spf"
            ? "error"
            : "success",
        text: noticeForDomain(checked),
      });
    } catch (error) {
      setNotice({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "The SPF check could not be completed.",
      });
    } finally {
      setCheckingDomain(null);
    }
  }

  return (
    <main className="app-shell" suppressHydrationWarning>
      <header className="site-header">
        <a className="wordmark" href="#top" aria-label="SenderStack home">
          <span className="wordmark-mark" aria-hidden="true">
            S/
          </span>
          <span>SenderStack</span>
        </a>
        <span className="header-note">SPF technology inventory</span>
      </header>

      <section className="hero" id="top">
        <div className="hero-copy">
          <p className="eyebrow">
            <span className="eyebrow-dot" aria-hidden="true" />
            DNS intelligence for email stacks
          </p>
          <h1>See who is allowed to send for any domain.</h1>
          <p className="hero-description">
            Trace every nested SPF include, identify the email tools behind it,
            and keep a dated inventory that gets smarter each time you check.
          </p>
        </div>

        <div className="scanner-panel">
          <form
            className="scanner-form"
            onSubmit={(event) => {
              event.preventDefault();
              void checkDomain(domainInput);
            }}
            suppressHydrationWarning
          >
            <label htmlFor="domain">Domain, URL, or work email</label>
            <div className="scanner-control">
              <span className="prompt-mark" aria-hidden="true">
                ↳
              </span>
              <input
                autoCapitalize="none"
                autoComplete="url"
                id="domain"
                name="domain"
                onChange={(event) => setDomainInput(event.target.value)}
                placeholder="acme.com"
                spellCheck={false}
                suppressHydrationWarning
                value={domainInput}
              />
              <button
                disabled={!domainInput.trim() || checkingDomain !== null}
                type="submit"
              >
                {checkingDomain ? "Tracing…" : "Trace SPF"}
                <span aria-hidden="true">→</span>
              </button>
            </div>
          </form>
          <p className="scanner-hint">
            Follows <code>include</code> and <code>redirect</code> records with
            loop and lookup-limit checks.
          </p>
          {notice ? (
            <div
              className={`notice notice-${notice.kind}`}
              role={notice.kind === "error" ? "alert" : "status"}
            >
              <span aria-hidden="true">
                {notice.kind === "success" ? "✓" : "!"}
              </span>
              {notice.text}
            </div>
          ) : null}
        </div>
      </section>

      <section className="inventory-section" aria-labelledby="inventory-title">
        <div className="section-heading">
          <div>
            <p className="section-kicker">Saved intelligence</p>
            <h2 id="inventory-title">Domain inventory</h2>
          </div>
          <div className="inventory-stats" aria-label="Inventory summary">
            <Stat value={inventory.summary.domainCount} label="domains" />
            <Stat value={inventory.summary.toolCount} label="tools" />
            <Stat value={inventory.summary.healthyCount} label="healthy" />
          </div>
        </div>

        {inventory.domains.length > 0 ? (
          <div className="inventory-toolbar">
            <label htmlFor="inventory-search">Filter inventory</label>
            <div className="search-field">
              <span aria-hidden="true">⌕</span>
              <input
                id="inventory-search"
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search domains or tools"
                suppressHydrationWarning
                type="search"
                value={search}
              />
            </div>
            <span className="result-count">
              {filteredDomains.length}{" "}
              {filteredDomains.length === 1 ? "domain" : "domains"}
            </span>
          </div>
        ) : null}

        {loading ? (
          <InventoryLoading />
        ) : filteredDomains.length > 0 ? (
          <div className="domain-list">
            {filteredDomains.map((domain) => (
              <DomainCard
                checking={checkingDomain === domain.name}
                domain={domain}
                key={domain.id}
                onRecheck={() => void checkDomain(domain.name)}
              />
            ))}
          </div>
        ) : inventory.domains.length > 0 ? (
          <div className="empty-state compact-empty">
            <span className="empty-glyph" aria-hidden="true">
              ⌕
            </span>
            <h3>No matching domains</h3>
            <p>Try a domain name or a tool such as Google Workspace.</p>
          </div>
        ) : (
          <div className="empty-state">
            <span className="empty-glyph" aria-hidden="true">
              ↳
            </span>
            <h3>Your sender inventory starts here.</h3>
            <p>
              Trace a domain above. Its detected tools, SPF evidence, added date,
              and latest check will be stored automatically.
            </p>
          </div>
        )}
      </section>

      <footer className="site-footer">
        <p>
          SenderStack reads public DNS records. A detected include is evidence of
          authorization, not proof that a service is actively sending mail.
        </p>
        <a href="/api/health">System status</a>
      </footer>
    </main>
  );
}

async function fetchInventory(): Promise<InventoryResponse> {
  const response = await fetch("/api/domains", { cache: "no-store" });
  const payload = (await response.json()) as InventoryResponse & {
    error?: string;
  };
  if (!response.ok) {
    throw new Error(payload.error ?? "Could not load the domain inventory.");
  }
  return payload;
}

function DomainCard({
  checking,
  domain,
  onRecheck,
}: {
  checking: boolean;
  domain: DomainInventoryItem;
  onRecheck: () => void;
}) {
  const result = domain.latestResult;
  return (
    <article className="domain-card">
      <div className="domain-card-main">
        <div className="domain-identity">
          <span className={`status-orb status-${domain.status}`} aria-hidden="true" />
          <div>
            <div className="domain-title-line">
              <h3>{domain.name}</h3>
              <StatusBadge status={domain.status} />
            </div>
            <p>
              Added {formatDate(domain.addedAt)}
              <span aria-hidden="true"> · </span>
              Last checked {formatDate(domain.lastCheckedAt)}
            </p>
          </div>
        </div>

        <button
          className="recheck-button"
          disabled={checking}
          onClick={onRecheck}
          type="button"
        >
          <span aria-hidden="true">↻</span>
          {checking ? "Tracing…" : "Recheck"}
        </button>
      </div>

      <div className="tool-strip">
        {domain.tools.length > 0 ? (
          domain.tools.map((tool) => (
            <div className="tool-card" key={tool.id}>
              <span className="tool-monogram" aria-hidden="true">
                {monogram(tool.name)}
              </span>
              <div>
                <strong>{tool.name}</strong>
                <span>{tool.category}</span>
              </div>
            </div>
          ))
        ) : (
          <p className="no-tools">
            {domain.status === "no_spf"
              ? "No SPF record is published."
              : domain.status === "error"
                ? domain.lastError ?? "DNS lookup failed."
                : "No known third-party sender was identified."}
          </p>
        )}
      </div>

      <details className="evidence-drawer">
        <summary>
          <span>
            View evidence
            <small>
              {domain.lookupCount} DNS{" "}
              {domain.lookupCount === 1 ? "lookup" : "lookups"}
            </small>
          </span>
          <span className="summary-plus" aria-hidden="true">
            +
          </span>
        </summary>
        <div className="evidence-body">
          {domain.spfRecord ? (
            <div className="evidence-block">
              <h4>Published SPF record</h4>
              <code className="record-code">{domain.spfRecord}</code>
            </div>
          ) : null}

          {domain.tools.length > 0 ? (
            <div className="evidence-block">
              <h4>Identified tools</h4>
              <div className="tool-evidence-list">
                {domain.tools.map((tool) => (
                  <div className="tool-evidence" key={tool.id}>
                    <div>
                      <strong>{tool.name}</strong>
                      <p>{tool.description}</p>
                    </div>
                    <div className="evidence-tags">
                      {tool.evidence.map((item) => (
                        <code
                          key={`${item.sourceDomain}-${item.mechanism}-${item.targetDomain}`}
                        >
                          {item.mechanism}:{item.targetDomain}
                        </code>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          {result && result.records.length > 1 ? (
            <div className="evidence-block">
              <h4>SPF path</h4>
              <ol className="spf-path">
                {result.records.map((record) => (
                  <li key={`${record.domain}-${record.depth}`}>
                    <span>{record.depth}</span>
                    <div>
                      <strong>{record.domain}</strong>
                      <code>{record.via}</code>
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          ) : null}

          {result &&
          (result.warnings.length > 0 ||
            result.unmatchedIncludes.length > 0) ? (
            <div className="evidence-block evidence-notes">
              <h4>Review notes</h4>
              <ul>
                {result.warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
                {result.unmatchedIncludes.map((hostname) => (
                  <li key={hostname}>
                    Unmapped SPF include: <code>{hostname}</code>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      </details>
    </article>
  );
}

function StatusBadge({ status }: { status: DomainInventoryItem["status"] }) {
  const labels: Record<DomainInventoryItem["status"], string> = {
    error: "Lookup error",
    healthy: "Healthy",
    no_spf: "No SPF",
    unchecked: "Not checked",
    warning: "Review",
  };
  return <span className={`status-badge status-badge-${status}`}>{labels[status]}</span>;
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="stat">
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

function InventoryLoading() {
  return (
    <div className="domain-list" aria-label="Loading domain inventory" role="status">
      {[0, 1].map((item) => (
        <div className="loading-card" key={item}>
          <span />
          <span />
          <span />
        </div>
      ))}
    </div>
  );
}

function noticeForDomain(domain: DomainInventoryItem): string {
  if (domain.status === "no_spf") {
    return `No SPF record was found for ${domain.name}. The check was saved.`;
  }
  if (domain.status === "error") {
    return domain.lastError
      ? `${domain.name}: ${domain.lastError}`
      : `The DNS check for ${domain.name} failed and was saved.`;
  }
  const count = domain.tools.length;
  return `${count} ${count === 1 ? "tool" : "tools"} identified for ${domain.name}.`;
}

function formatDate(value: string | null): string {
  if (!value) return "never";
  return new Intl.DateTimeFormat("en", {
    day: "numeric",
    month: "short",
    year: "numeric",
  }).format(new Date(value));
}

function monogram(name: string): string {
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0])
    .join("")
    .toUpperCase();
}
