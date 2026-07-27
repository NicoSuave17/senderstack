"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import type {
  DomainInventoryItem,
  InventoryResponse,
  InventoryTool,
} from "@/lib/inventory";
import type { SpfEvidence } from "@/lib/spf/catalog";
import type { LearningCandidate } from "@/lib/learning";
import type {
  ReconResult,
  ReconStageId,
  TechnologyEvidence,
} from "@/lib/recon/types";
import { TECHNOLOGY_CATEGORIES } from "@/lib/recon/types";

const EMPTY_INVENTORY: InventoryResponse = {
  domains: [],
  summary: {
    domainCount: 0,
    healthyCount: 0,
    learningCandidateCount: 0,
    toolCount: 0,
    warningCount: 0,
  },
};

type Notice = {
  kind: "error" | "success";
  text: string;
};

type ScanProgress = {
  percent: number;
  stage: ReconStageId;
};

type ScanApiResponse = {
  complete: boolean;
  domain: DomainInventoryItem | null;
  error?: string;
  nextStage: ReconStageId | null;
  progress: number;
  scanId: string;
  stage: ReconStageId | null;
};

export function SpfDashboard() {
  const [inventory, setInventory] =
    useState<InventoryResponse>(EMPTY_INVENTORY);
  const [domainInput, setDomainInput] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [checkingDomain, setCheckingDomain] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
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
        domain.tools.some(
          (tool) =>
            tool.name.toLowerCase().includes(query) ||
            tool.category.toLowerCase().includes(query),
        ),
    );
  }, [inventory.domains, search]);

  async function checkDomain(value: string) {
    const submitted = value.trim();
    if (!submitted || checkingDomain) return;

    setNotice(null);
    setCheckingDomain(submitted);
    setScanProgress({ percent: 2, stage: "foundation" });
    try {
      let scanId: string | undefined;
      let stage: ReconStageId | undefined = "foundation";
      let checked: DomainInventoryItem | null = null;

      while (stage) {
        const activeStage = stage;
        setScanProgress((current) => ({
          percent: current?.percent ?? 2,
          stage: activeStage,
        }));
        const response = await fetch("/api/domains", {
          body: JSON.stringify({
            domain: submitted,
            scanId,
            stage: activeStage,
          }),
          headers: { "content-type": "application/json" },
          method: "POST",
        });
        const payload = (await response.json()) as ScanApiResponse;
        if (!response.ok) {
          throw new Error(
            payload.error ?? "The domain intelligence scan could not be completed.",
          );
        }

        scanId = payload.scanId;
        checked = payload.domain;
        if (payload.nextStage) {
          setScanProgress({
            percent: payload.progress,
            stage: payload.nextStage,
          });
        }
        stage = payload.nextStage ?? undefined;
      }

      if (!checked) {
        throw new Error("The completed scan was not returned from storage.");
      }

      await refreshInventory();
      setDomainInput("");
      setNotice({
        kind: checked.status === "error" ? "error" : "success",
        text: noticeForDomain(checked),
      });
    } catch (error) {
      setNotice({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "The domain intelligence scan could not be completed.",
      });
    } finally {
      setCheckingDomain(null);
      setScanProgress(null);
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
        <span className="header-note">Zero-cost public domain intelligence</span>
      </header>

      <section className="hero" id="top">
        <div className="hero-copy">
          <p className="eyebrow">
            <span className="eyebrow-dot" aria-hidden="true" />
            Public domain intelligence
          </p>
          <h1>Reveal the stack behind any domain.</h1>
          <p className="hero-description">
            Map infrastructure, certificates, software, APIs, historical URLs,
            security posture, and business signals from free public evidence.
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
                {checkingDomain ? "Scanning…" : "Scan domain"}
                <span aria-hidden="true">→</span>
              </button>
            </div>
          </form>
          <p className="scanner-hint">
            Runs bounded, resumable public-record stages with no paid data providers.
            Unknown fingerprints enter a learning queue instead of becoming guesses.
          </p>
          {scanProgress ? (
            <div
              className="scan-progress"
              aria-label={`Scan ${scanProgress.percent}% complete`}
              role="status"
            >
              <div>
                <span>{stageLabel(scanProgress.stage)}</span>
                <strong>{scanProgress.percent}%</strong>
              </div>
              <span className="progress-track" aria-hidden="true">
                <span style={{ width: `${Math.max(4, scanProgress.percent)}%` }} />
              </span>
            </div>
          ) : null}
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
            <Stat
              value={inventory.summary.learningCandidateCount}
              label="learning signals"
            />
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
                placeholder="Search domains, tools, or categories"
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
            <p>Try a domain, provider, or category such as CDN.</p>
          </div>
        ) : (
          <div className="empty-state">
            <span className="empty-glyph" aria-hidden="true">
              ↳
            </span>
            <h3>Your domain intelligence starts here.</h3>
            <p>
              Scan a domain above. Detected technologies, pixels, DNS and HTML
              evidence, first-seen dates, and the latest check are stored automatically.
            </p>
          </div>
        )}
      </section>

      <LearningQueue
        expectedCount={inventory.summary.learningCandidateCount}
      />

      <footer className="site-footer">
        <p>
          SenderStack uses free public DNS, web, certificate, registration,
          routing, archive, package, and vulnerability sources. Every claim retains
          its evidence; unknown signals are stored for catalog learning.
        </p>
        <a href="/api/health">System status</a>
      </footer>
    </main>
  );
}

function LearningQueue({ expectedCount }: { expectedCount: number }) {
  const [candidates, setCandidates] = useState<LearningCandidate[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [providerName, setProviderName] = useState("");
  const [category, setCategory] = useState<(typeof TECHNOLOGY_CATEGORIES)[number]>(
    "Cloud & infrastructure",
  );
  const [description, setDescription] = useState("");
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    const response = await fetch("/api/learning?limit=100", {
      cache: "no-store",
    });
    const payload = (await response.json()) as {
      candidates?: LearningCandidate[];
      error?: string;
    };
    if (!response.ok) {
      throw new Error(payload.error ?? "Could not load learning candidates.");
    }
    setCandidates(payload.candidates ?? []);
  }, []);

  useEffect(() => {
    if (expectedCount === 0) return;
    let cancelled = false;
    void fetch("/api/learning?limit=100", { cache: "no-store" })
      .then(async (response) => {
        const payload = (await response.json()) as {
          candidates?: LearningCandidate[];
          error?: string;
        };
        if (!response.ok) {
          throw new Error(
            payload.error ?? "Could not load learning candidates.",
          );
        }
        if (!cancelled) setCandidates(payload.candidates ?? []);
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setMessage(
            error instanceof Error
              ? error.message
              : "Could not load learning candidates.",
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [expectedCount, refresh]);

  const observed = candidates.filter((item) => item.status === "observed");
  const selected = observed.find((item) => item.id === selectedId) ?? null;

  async function review(action: "approve" | "dismiss") {
    if (!selected || saving) return;
    setSaving(true);
    setMessage(null);
    try {
      const response = await fetch("/api/learning", {
        body: JSON.stringify({
          action,
          category,
          description,
          fingerprintId: selected.id,
          providerName,
        }),
        headers: { "content-type": "application/json" },
        method: "POST",
      });
      const payload = (await response.json()) as {
        candidate?: LearningCandidate;
        error?: string;
      };
      if (!response.ok) {
        throw new Error(payload.error ?? "The learning review could not be saved.");
      }
      setSelectedId(null);
      setProviderName("");
      setDescription("");
      setMessage(
        action === "approve"
          ? "Fingerprint approved. Future scans will apply this catalog rule."
          : "Fingerprint dismissed.",
      );
      await refresh();
    } catch (error) {
      setMessage(
        error instanceof Error
          ? error.message
          : "The learning review could not be saved.",
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="learning-section" aria-labelledby="learning-title">
      <div className="section-heading">
        <div>
          <p className="section-kicker">Evidence catalog</p>
          <h2 id="learning-title">Learning queue</h2>
        </div>
        <span className="learning-count">
          {expectedCount} uncatalogued signals
        </span>
      </div>
      <p className="learning-intro">
        SenderStack groups unknown DNS, script, and cookie fingerprints across
        domains. Approve a rule only after verifying the provider; approved rules
        are applied automatically on future scans.
      </p>
      {observed.length > 0 ? (
        <div className="learning-layout">
          <div className="learning-list" role="list">
            {observed.slice(0, 40).map((candidate) => (
              <button
                className={
                  selectedId === candidate.id
                    ? "learning-item learning-item-selected"
                    : "learning-item"
                }
                key={candidate.id}
                onClick={() => {
                  setSelectedId(candidate.id);
                  setMessage(null);
                }}
                role="listitem"
                type="button"
              >
                <span>{candidate.fingerprintType.replaceAll("-", " ")}</span>
                <strong>{candidate.value}</strong>
                <small>
                  {candidate.domainCount}{" "}
                  {candidate.domainCount === 1 ? "domain" : "domains"}
                </small>
              </button>
            ))}
          </div>
          {selected ? (
            <form
              className="learning-review"
              onSubmit={(event) => {
                event.preventDefault();
                void review("approve");
              }}
            >
              <div>
                <span>Observed fingerprint</span>
                <code>{selected.sample}</code>
              </div>
              <label>
                Verified provider name
                <input
                  onChange={(event) => setProviderName(event.target.value)}
                  placeholder="Provider or technology"
                  required
                  value={providerName}
                />
              </label>
              <label>
                Category
                <select
                  onChange={(event) =>
                    setCategory(
                      event.target.value as (typeof TECHNOLOGY_CATEGORIES)[number],
                    )
                  }
                  value={category}
                >
                  {TECHNOLOGY_CATEGORIES.map((item) => (
                    <option key={item} value={item}>
                      {item}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Evidence-backed description
                <textarea
                  onChange={(event) => setDescription(event.target.value)}
                  placeholder="Why this exact fingerprint identifies the provider"
                  required
                  rows={4}
                  value={description}
                />
              </label>
              <div className="learning-actions">
                <button disabled={saving} type="submit">
                  Approve rule
                </button>
                <button
                  disabled={saving}
                  onClick={() => void review("dismiss")}
                  type="button"
                >
                  Dismiss
                </button>
              </div>
            </form>
          ) : (
            <div className="learning-placeholder">
              Select a fingerprint to review its exact observation.
            </div>
          )}
        </div>
      ) : (
        <div className="learning-empty">
          {expectedCount > 0
            ? "Loading the strongest uncatalogued signals…"
            : "Run a full scan to begin accumulating uncatalogued fingerprints."}
        </div>
      )}
      {message ? <p className="learning-message" role="status">{message}</p> : null}
    </section>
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
  const recon = isReconResult(domain.latestResult)
    ? domain.latestResult
    : null;
  const spf = recon?.spf ?? (
    domain.latestResult && !isReconResult(domain.latestResult)
      ? domain.latestResult
      : null
  );

  return (
    <article className="domain-card" data-domain={domain.name}>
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
          {checking ? "Scanning…" : "Recheck"}
        </button>
      </div>

      {recon ? <PostureStrip result={recon} /> : null}

      <div className="tool-strip">
        {domain.tools.length > 0 ? (
          domain.tools.map((tool) => (
            <div className="tool-card" key={tool.id}>
              <span className="tool-monogram" aria-hidden="true">
                {monogram(tool.name)}
              </span>
              <div>
                <strong>{tool.name}</strong>
                <span>
                  {tool.category}
                  {tool.severity ? ` · ${tool.severity}` : ""}
                </span>
                <small>Seen {formatDate(tool.firstSeenAt)}</small>
              </div>
            </div>
          ))
        ) : (
          <p className="no-tools">
            {domain.status === "error"
              ? domain.lastError ?? "DNS lookup failed."
              : "No catalogued technology was identified from DNS or the initial webpage."}
          </p>
        )}
      </div>

      <details className="evidence-drawer">
        <summary>
          <span>
            View full evidence
            <small>
              {domain.lookupCount} DNS{" "}
              {domain.lookupCount === 1 ? "question" : "questions"}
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
            <div className="evidence-block evidence-wide">
              <h4>Identified technologies</h4>
              <div className="tool-evidence-list">
                {domain.tools.map((tool) => (
                  <ToolEvidence key={tool.id} tool={tool} />
                ))}
              </div>
            </div>
          ) : null}

          {recon ? <DnsRecordEvidence result={recon} /> : null}

          {spf && spf.records.length > 1 ? (
            <div className="evidence-block">
              <h4>SPF path</h4>
              <ol className="spf-path">
                {spf.records.map((record) => (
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

          {spf &&
          ((recon?.warnings.length ?? spf.warnings.length) > 0 ||
            spf.unmatchedIncludes.length > 0) ? (
            <div className="evidence-block evidence-notes">
              <h4>Review notes</h4>
              <ul>
                {(recon?.warnings ?? spf.warnings).map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
                {spf.unmatchedIncludes.map((hostname) => (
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

function PostureStrip({ result }: { result: ReconResult }) {
  const mxCount =
    result.records.foundation.find((query) => query.type === "MX")?.records
      .length ?? 0;
  const composite =
    result.schemaVersion === 4 ? result.securityPosture.overall : null;
  return (
    <div className="posture-strip" aria-label="Domain security posture">
      <PostureItem
        label="SPF"
        value={result.spfPosture.allPolicy.replace("_", " ")}
        tone={
          result.spfPosture.allPolicy === "hardfail"
            ? "good"
            : result.spfPosture.allPolicy === "allow_all"
              ? "bad"
              : "warn"
        }
      />
      <PostureItem
        label="DMARC"
        value={result.mailSecurity.dmarc.policy ?? "missing"}
        tone={
          result.mailSecurity.dmarc.policy === "reject"
            ? "good"
            : result.mailSecurity.dmarc.policy
              ? "warn"
              : "bad"
        }
      />
      <PostureItem
        label="DNSSEC"
        value={result.dnssec.status}
        tone={result.dnssec.status === "validated" ? "good" : "warn"}
      />
      <PostureItem
        label="Mail routes"
        value={String(mxCount)}
        tone={mxCount > 0 ? "neutral" : "warn"}
      />
      <PostureItem
        label="Website"
        value={result.website?.status ?? "not scanned"}
        tone={
          result.website?.status === "scanned"
            ? "good"
            : result.website?.status === "limited"
              ? "warn"
              : result.website
                ? "bad"
                : "neutral"
        }
      />
      <PostureItem
        label="Overall"
        value={composite ? `${composite.grade} · ${composite.score}` : "legacy"}
        tone={
          !composite
            ? "neutral"
            : composite.score >= 80
            ? "good"
            : composite.score >= 60
              ? "warn"
              : "bad"
        }
      />
      <PostureItem
        label="Coverage"
        value={`${result.coverage.completedStages.length}/${result.coverage.requestedStages}`}
        tone="good"
      />
    </div>
  );
}

function PostureItem({
  label,
  tone,
  value,
}: {
  label: string;
  tone: "bad" | "good" | "neutral" | "warn";
  value: string;
}) {
  return (
    <div className={`posture-item posture-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function ToolEvidence({ tool }: { tool: InventoryTool }) {
  return (
    <div className="tool-evidence">
      <div>
        <strong>{tool.name}</strong>
        <p>{tool.description}</p>
        <small>
          First seen {formatDate(tool.firstSeenAt)} · Last seen{" "}
          {formatDate(tool.lastSeenAt)}
        </small>
      </div>
      <div className="evidence-tags">
        {tool.evidence.map((item, index) => {
          const normalized = normalizeEvidence(item);
          return (
            <code
              key={`${normalized.label}-${normalized.value}-${index}`}
              title={normalized.value}
            >
              {normalized.label}: {truncate(normalized.value, 72)}
            </code>
          );
        })}
      </div>
    </div>
  );
}

function DnsRecordEvidence({ result }: { result: ReconResult }) {
  const populated = result.records.foundation.filter(
    (query) => query.records.length > 0,
  );
  return (
    <>
      <div className="evidence-block">
        <h4>Core DNS records</h4>
        <div className="dns-record-list">
          {populated.map((query) => (
            <div key={`${query.name}-${query.type}`}>
              <strong>{query.type}</strong>
              <span>
                {query.records
                  .map((record) => truncate(record.data, 90))
                  .join(" · ")}
              </span>
            </div>
          ))}
        </div>
      </div>
      <div className="evidence-block">
        <h4>Mail security</h4>
        <div className="dns-record-list">
          <RecordSummary
            label="DMARC"
            value={result.mailSecurity.dmarc.record ?? "Not published"}
          />
          <RecordSummary
            label="MTA-STS"
            value={result.mailSecurity.mtaSts ?? "Not published"}
          />
          <RecordSummary
            label="TLS-RPT"
            value={result.mailSecurity.tlsRpt ?? "Not published"}
          />
          <RecordSummary
            label="BIMI"
            value={result.mailSecurity.bimi ?? "Not published"}
          />
          <RecordSummary
            label="DKIM"
            value={`${result.mailSecurity.dkim.filter((finding) => !finding.revoked).length} active · ${result.mailSecurity.dkim.filter((finding) => finding.revoked).length} revoked`}
          />
        </div>
      </div>
      {result.website ? (
        <div className="evidence-block">
          <h4>Website scan</h4>
          <div className="dns-record-list">
            <RecordSummary label="Status" value={result.website.status} />
            <RecordSummary
              label="Page"
              value={result.website.finalUrl ?? result.website.requestedUrl}
            />
            <RecordSummary
              label="HTTP"
              value={
                result.website.statusCode === null
                  ? "No response"
                  : String(result.website.statusCode)
              }
            />
            <RecordSummary
              label="Scripts"
              value={`${result.website.scriptSourceCount} external · ${result.website.inlineScriptCount} inline`}
            />
            <RecordSummary
              label="Embeds"
              value={String(result.website.embeddedResourceCount)}
            />
            <RecordSummary
              label="Page size"
              value={`${Math.round(result.website.bytesRead / 1024)} KB`}
            />
            {result.website.error ? (
              <RecordSummary label="Note" value={result.website.error} />
            ) : null}
          </div>
        </div>
      ) : null}
      {result.schemaVersion === 4 ? (
        <div className="evidence-block">
        <h4>Public intelligence</h4>
        <div className="dns-record-list">
          <RecordSummary
            label="Subdomains"
            value={`${result.publicIntelligence.subdomains.length} discovered · ${result.coverage.ctSubdomainsDiscovered} from certificates`}
          />
          <RecordSummary
            label="DNS discovery"
            value={`${result.coverage.dnsBruteLabelsAttempted} labels attempted`}
          />
          <RecordSummary
            label="Network"
            value={`${result.publicIntelligence.asns.length} ASN/prefix observations`}
          />
          <RecordSummary
            label="History"
            value={`${result.publicIntelligence.historicalUrls.length} archived URLs`}
          />
          <RecordSummary
            label="Paths"
            value={`${result.publicIntelligence.web.paths.length} distinct public responses`}
          />
          <RecordSummary
            label="Learning queue"
            value={`${result.publicIntelligence.unknownFingerprints.length} uncatalogued fingerprints`}
          />
          <RecordSummary
            label="Maturity"
            value={result.maturityAssessment.overallMaturity}
          />
          <RecordSummary
            label="Business profile"
            value={`${result.businessProfile.businessModel.join(", ")} · ${result.businessProfile.customerType}`}
          />
        </div>
        </div>
      ) : null}
      {result.schemaVersion === 4 && result.changes.length > 0 ? (
        <div className="evidence-block evidence-notes">
          <h4>Changes since last scan</h4>
          <ul>
            {result.changes.slice(0, 30).map((change, index) => (
              <li key={`${change.changeType}-${index}`}>{change.description}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </>
  );
}

function RecordSummary({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <strong>{label}</strong>
      <span title={value}>{truncate(value, 90)}</span>
    </div>
  );
}

function normalizeEvidence(
  evidence: SpfEvidence | TechnologyEvidence,
): { label: string; value: string } {
  if ("signal" in evidence) {
    return {
      label: `${evidence.signal.toUpperCase()} · ${evidence.confidence}`,
      value: evidence.value,
    };
  }
  return {
    label: evidence.mechanism.toUpperCase(),
    value: evidence.targetDomain,
  };
}

function isReconResult(value: unknown): value is ReconResult {
  return Boolean(
    value &&
      typeof value === "object" &&
      "schemaVersion" in value &&
      (value.schemaVersion === 2 ||
        value.schemaVersion === 3 ||
        value.schemaVersion === 4),
  );
}

function StatusBadge({ status }: { status: DomainInventoryItem["status"] }) {
  const labels: Record<DomainInventoryItem["status"], string> = {
    error: "Lookup error",
    healthy: "Healthy",
    no_spf: "Legacy: no SPF",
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
  if (domain.status === "error") {
    return domain.lastError
      ? `${domain.name}: ${domain.lastError}`
      : `The domain scan for ${domain.name} failed and was saved.`;
  }
  const count = domain.tools.length;
  return `${count} ${count === 1 ? "technology" : "technologies"} identified for ${domain.name}.`;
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

function truncate(value: string, length: number): string {
  return value.length > length ? `${value.slice(0, length - 1)}…` : value;
}

function stageLabel(stage: ReconStageId): string {
  if (stage.startsWith("dns-brute-")) {
    return `Expanding public DNS (${stage.slice(-2)}/22)`;
  }
  const labels: Partial<Record<ReconStageId, string>> = {
    asn: "Mapping public network ownership",
    ct: "Reading Certificate Transparency",
    cve: "Correlating observed software versions",
    foundation: "Reading core DNS",
    "js-analysis": "Inspecting public JavaScript",
    learning: "Capturing unknown fingerprints",
    mail: "Checking mail security",
    packages: "Checking public package registries",
    "paths-1": "Checking public paths",
    "paths-2": "Finishing public path checks",
    "services-1": "Probing service aliases",
    "services-2": "Mapping SaaS endpoints",
    "services-3": "Inspecting infrastructure",
    "services-4": "Finishing service discovery",
    spf: "Tracing SPF senders",
    tls: "Reviewing TLS and HSTS",
    wayback: "Reading public web history",
    "web-deep": "Analyzing web security and metadata",
    website: "Reading website technologies",
    whois: "Reading public registration data",
  };
  return labels[stage] ?? "Expanding public intelligence";
}
