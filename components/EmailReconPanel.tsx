"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  EmailReconApiResponse,
  EmailReconHistoryItem,
  EmailReconResult,
  EmailReconStageId,
} from "@/lib/email-recon/types";
import { orchestrateEmailRecon } from "@/lib/email-recon/orchestrator";
import {
  createEmailReconJsonExport,
  emailReconToCsv,
} from "@/lib/email-recon/export";
import {
  fetchGhuntBridgeLookup,
  isGhuntBridgeConfigured,
  loadGhuntBridgeSettings,
  type GhuntBridgeSettings,
} from "@/lib/ghunt/browser";

type Notice = {
  kind: "error" | "success";
  text: string;
};

type ScanProgress = {
  percent: number;
  stage: EmailReconStageId;
};

type EmailReconHistoryResponse = {
  history?: EmailReconHistoryItem[];
};

type EmailReconPanelProps = {
  initialRequest?: {
    email: string;
    id: number;
  } | null;
  onInitialRequestHandled?: (requestId: number) => void;
};

const STAGE_LABELS: Record<EmailReconStageId, string> = {
  "email-foundation": "Validating email",
  "email-breach": "Checking breach databases",
  "email-paste": "Searching paste sites",
  "email-gravatar": "Looking up Gravatar",
  "email-account-enum": "Enumerating service accounts",
  "email-google-profile": "Profiling Google account",
  "email-synthesis": "Synthesizing exposure assessment",
};

function stageLabel(stage: EmailReconStageId): string {
  return STAGE_LABELS[stage] ?? stage;
}

async function fetchEmailReconHistory(
  signal?: AbortSignal,
): Promise<EmailReconHistoryItem[] | null> {
  const response = await fetch("/api/email-recon?history=1", {
    headers: { "cache-control": "no-store" },
    signal,
  });
  if (!response.ok) return null;
  const body = (await response.json()) as EmailReconHistoryResponse;
  return body.history ?? [];
}

export function EmailReconPanel({
  initialRequest = null,
  onInitialRequestHandled,
}: EmailReconPanelProps = {}) {
  const [emailInput, setEmailInput] = useState("");
  const [checkingEmail, setCheckingEmail] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [result, setResult] = useState<EmailReconResult | null>(null);
  const [history, setHistory] = useState<EmailReconHistoryItem[]>([]);
  const [ghuntBridgeSettings, setGhuntBridgeSettings] =
    useState<GhuntBridgeSettings | null>(null);
  const handledInitialRequestId = useRef<number | null>(null);

  useEffect(() => {
    setGhuntBridgeSettings(loadGhuntBridgeSettings());
  }, []);

  const runEmailReconStage = useCallback(
    async (
      email: string,
      scanId: string | undefined,
      stage: EmailReconStageId | undefined,
      googleProfile?: unknown,
    ): Promise<EmailReconApiResponse> => {
      const browserBridgeSettings =
        ghuntBridgeSettings ?? loadGhuntBridgeSettings();
      if (
        stage === "email-google-profile" &&
        browserBridgeSettings &&
        isGhuntBridgeConfigured(browserBridgeSettings)
      ) {
        try {
          const bridgeLookup = await fetchGhuntBridgeLookup(
            browserBridgeSettings,
            email,
            AbortSignal.timeout(30_000),
          );
          googleProfile = bridgeLookup;
        } catch {
          // Fall back to the configured SenderStack backend for this stage.
        }
      }

      const response = await fetch("/api/email-recon", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email, googleProfile, scanId, stage }),
      });
      if (!response.ok) {
        const body = (await response.json().catch(() => ({}))) as {
          error?: string;
        };
        throw new Error(body.error ?? `HTTP ${response.status}`);
      }
      return (await response.json()) as EmailReconApiResponse;
    },
    [ghuntBridgeSettings],
  );

  const fetchScanStatus = useCallback(async (scanId: string) => {
    const response = await fetch(
      `/api/email-recon?scanId=${encodeURIComponent(scanId)}`,
      { headers: { "cache-control": "no-store" } },
    );
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return (await response.json()) as EmailReconApiResponse;
  }, []);

  const loadHistory = useCallback(async () => {
    const items = await fetchEmailReconHistory();
    if (items) setHistory(items);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void fetchEmailReconHistory(controller.signal)
      .then((items) => {
        if (items) setHistory(items);
      })
      .catch((error: unknown) => {
        if (
          !(error instanceof DOMException && error.name === "AbortError")
        ) {
          // Saved history is supplemental; lookup remains available if it fails.
        }
      });
    return () => controller.abort();
  }, []);

  const openHistory = useCallback(
    async (scanId: string) => {
      try {
        const saved = await fetchScanStatus(scanId);
        if (saved.result) {
          setResult(saved.result);
          setNotice({
            kind: "success",
            text: `Opened saved lookup from ${new Date(
              saved.result.checkedAt,
            ).toLocaleString()}.`,
          });
        }
      } catch {
        setNotice({
          kind: "error",
          text: "That saved email report is no longer available.",
        });
      }
    },
    [fetchScanStatus],
  );

  const checkEmail = useCallback(
    async (value: string) => {
      const submitted = value.trim().toLowerCase();
      if (!submitted || checkingEmail) return;

      setNotice(null);
      setResult(null);
      setCheckingEmail(submitted);
      setScanProgress({ percent: 2, stage: "email-foundation" });

      try {
        const completed = await orchestrateEmailRecon({
          email: submitted,
          fetchStatus: fetchScanStatus,
          onStage: (activeStage, progress) => {
            setScanProgress({
              percent: progress,
              stage: activeStage,
            });
          },
          runStage: runEmailReconStage,
        });

        setResult(completed.result);
        void loadHistory();
        setNotice({
          kind: "success",
          text: `Lookup complete for ${completed.result.checkedEmail}.`,
        });
      } catch (error) {
        setNotice({
          kind: "error",
          text:
            error instanceof Error
              ? error.message
              : "The email lookup could not be completed.",
        });
      } finally {
        setCheckingEmail(null);
        setScanProgress(null);
      }
    },
    [checkingEmail, fetchScanStatus, loadHistory, runEmailReconStage],
  );

  useEffect(() => {
    if (
      !initialRequest ||
      handledInitialRequestId.current === initialRequest.id
    ) {
      return;
    }
    handledInitialRequestId.current = initialRequest.id;
    setEmailInput(initialRequest.email);
    onInitialRequestHandled?.(initialRequest.id);
    void checkEmail(initialRequest.email);
  }, [checkEmail, initialRequest, onInitialRequestHandled]);

  return (
    <div className="email-recon-panel">
      <form
        className="scanner-form"
        onSubmit={(event) => {
          event.preventDefault();
          void checkEmail(emailInput);
        }}
        suppressHydrationWarning
      >
        <label htmlFor="email">Email address</label>
        <div className="scanner-control">
          <span className="prompt-mark" aria-hidden="true">
            @
          </span>
          <input
            autoCapitalize="none"
            autoComplete="email"
            id="email"
            name="email"
            onChange={(event) => setEmailInput(event.target.value)}
            placeholder="nico@invoca.com"
            spellCheck={false}
            suppressHydrationWarning
            type="email"
            value={emailInput}
          />
          <button
            disabled={!emailInput.trim() || checkingEmail !== null}
            type="submit"
          >
            {checkingEmail ? "Looking up…" : "Look up email"}
            <span aria-hidden="true">→</span>
          </button>
        </div>
      </form>

      <p className="scanner-hint">
        Checks configured public sources for breach, profile, and account
        exposure. The complete email address is sent to the named lookup
        sources, including Have I Been Pwned and Gravatar; no message is sent to
        the target inbox.
      </p>

      <div
        className={
          ghuntBridgeSettings && isGhuntBridgeConfigured(ghuntBridgeSettings)
            ? "ghunt-bridge-banner ghunt-bridge-banner-ready"
            : "ghunt-bridge-banner"
        }
      >
        <div>
          <strong>
            {ghuntBridgeSettings && isGhuntBridgeConfigured(ghuntBridgeSettings)
              ? "Local GHunt bridge paired"
              : "Google-profile enrichment is available"}
          </strong>
          <p>
            {ghuntBridgeSettings && isGhuntBridgeConfigured(ghuntBridgeSettings)
              ? `This browser will send the Google-profile stage to ${ghuntBridgeSettings.bridgeUrl} and SenderStack will store only the normalized result.`
              : "Set up the local GHunt bridge in your account settings to use your own Google login for profile enrichment."}
          </p>
        </div>
        <a href="/account">
          {ghuntBridgeSettings && isGhuntBridgeConfigured(ghuntBridgeSettings)
            ? "Edit pairing"
            : "Set it up"}
        </a>
      </div>

      {scanProgress ? (
        <div
          className="scan-progress"
          aria-label={`Lookup ${scanProgress.percent}% complete`}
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

      {history.length > 0 ? (
        <EmailReconHistory items={history} onSelect={openHistory} />
      ) : null}
      {result ? <EmailReconResultDisplay result={result} /> : null}
    </div>
  );
}

function EmailReconHistory({
  items,
  onSelect,
}: {
  items: EmailReconHistoryItem[];
  onSelect: (scanId: string) => Promise<void>;
}) {
  return (
    <details className="email-history">
      <summary>
        <span>Saved email reports</span>
        <strong>{items.length}</strong>
      </summary>
      <div className="email-history-list">
        {items.map((item) => (
          <button
            key={item.scanId}
            onClick={() => void onSelect(item.scanId)}
            type="button"
          >
            <span>
              <strong>{item.email}</strong>
              <small>{new Date(item.checkedAt).toLocaleString()}</small>
            </span>
            <span>
              <strong>{item.exposureScore}</strong>
              <small>{item.exposureLevel}</small>
            </span>
            <span>
              {item.breachCount} breaches · {item.pasteCount} pastes
            </span>
          </button>
        ))}
      </div>
    </details>
  );
}

function EmailReconResultDisplay({ result }: { result: EmailReconResult }) {
  const summary = useMemo(() => summarizeBreaches(result), [result]);
  const stageCoverage = result.coverage.stageCoverage ?? [];
  const confirmedAccounts = result.accountExistence.filter(
    (account) => account.exists,
  );
  return (
    <div className="email-recon-result">
      <div className="result-header">
        <div>
          <p className="section-kicker">Email exposure assessment</p>
          <h3>{result.checkedEmail}</h3>
          <p className="result-meta">
            {result.providerType} · {result.emailDomain} ·{" "}
            {new Date(result.checkedAt).toLocaleString()}
          </p>
          <div className="email-export-actions">
            <button
              onClick={() =>
                downloadEmailFile(
                  `${safeEmailFileName(result.checkedEmail)}-senderstack.json`,
                  JSON.stringify(createEmailReconJsonExport(result), null, 2),
                  "application/json",
                )
              }
              type="button"
            >
              Export JSON
            </button>
            <button
              onClick={() =>
                downloadEmailFile(
                  `${safeEmailFileName(result.checkedEmail)}-senderstack.csv`,
                  emailReconToCsv(result),
                  "text/csv;charset=utf-8",
                )
              }
              type="button"
            >
              Export CSV
            </button>
          </div>
        </div>
        <div
          className={`exposure-badge exposure-${result.exposure.exposureLevel}`}
        >
          <span className="exposure-score">
            {result.exposure.overallExposureScore}
          </span>
          <span className="exposure-level">
            {result.exposure.exposureLevel}
          </span>
        </div>
      </div>

      <div className="email-summary-grid">
        <article>
          <span>Breaches</span>
          <strong>{result.breaches.length}</strong>
          <small>{summary.verified} verified</small>
        </article>
        <article>
          <span>Password exposure</span>
          <strong>{summary.passwordBreaches}</strong>
          <small>breaches containing password data</small>
        </article>
        <article>
          <span>Latest breach</span>
          <strong>{summary.latestDate ?? "Unknown"}</strong>
          <small>most recent retained breach date</small>
        </article>
        <article>
          <span>Accounts observed</span>
          <strong>{confirmedAccounts.length}</strong>
          <small>{result.coverage.servicesProbed} services probed</small>
        </article>
        <article>
          <span>Paste records</span>
          <strong>{result.pastes.length}</strong>
          <small>from configured public sources</small>
        </article>
      </div>

      {result.exposure.keyFindings.length > 0 ? (
        <div className="result-section">
          <h4>Key findings</h4>
          <ul className="findings-list">
            {result.exposure.keyFindings.map((finding) => (
              <li key={finding}>{finding}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="result-section">
        <h4>Source coverage</h4>
        <p className="result-section-intro">
          “Not configured” means no check was performed. It does not mean the
          email was absent from that source.
        </p>
        {stageCoverage.length > 0 ? (
          <div className="email-coverage-grid">
            {stageCoverage.map((stage) => (
              <article key={stage.stage}>
                <div>
                  <strong>{stageLabel(stage.stage)}</strong>
                  <span className={`coverage-state coverage-${stage.status}`}>
                    {stage.status}
                  </span>
                </div>
                <small>
                  {stage.sourcesQueried} sources · {stage.servicesProbed} services
                  · {stage.recordsFound} records
                </small>
                {stage.note ? <p>{stage.note}</p> : null}
              </article>
            ))}
          </div>
        ) : (
          <p className="coverage-legacy-note">
            This saved lookup predates itemized source coverage.
          </p>
        )}
      </div>

      {summary.topDataClasses.length > 0 ? (
        <div className="result-section">
          <h4>Most exposed data types</h4>
          <div className="email-data-class-summary">
            {summary.topDataClasses.map(([name, count]) => (
              <span key={name}>
                {name} <strong>{count}</strong>
              </span>
            ))}
          </div>
        </div>
      ) : null}

      {result.breaches.length > 0 ? (
        <details className="email-result-disclosure">
          <summary>
            <span>Individual breach records</span>
            <strong>{result.breaches.length}</strong>
          </summary>
          <div className="breach-list">
            {result.breaches.slice(0, 60).map((breach, index) => (
              <div
                key={`${breach.breachName}-${breach.source}-${index}`}
                className="breach-card"
              >
                <div className="breach-header">
                  <strong>{breach.breachName}</strong>
                  {breach.verified ? (
                    <span className="tag tag-verified">verified</span>
                  ) : null}
                </div>
                <div className="breach-meta">
                  {breach.breachDate ? <span>{breach.breachDate}</span> : null}
                  <span className="source-tag">{breach.source}</span>
                </div>
                {breach.dataClasses.length > 0 ? (
                  <div className="data-classes">
                    {breach.dataClasses.map((dataClass) => (
                      <span key={dataClass} className="data-class-tag">
                        {dataClass}
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ))}
            {result.breaches.length > 60 ? (
              <p className="coverage-legacy-note">
                Showing 60 of {result.breaches.length}. The JSON and CSV exports
                contain every retained record.
              </p>
            ) : null}
          </div>
        </details>
      ) : null}

      {confirmedAccounts.length > 0 ? (
        <details className="email-result-disclosure">
          <summary>
            <span>Observed account registrations</span>
            <strong>{confirmedAccounts.length}</strong>
          </summary>
          <div className="account-list">
            {confirmedAccounts.map((account) => (
              <div key={account.serviceDomain} className="account-card">
                <strong>{account.serviceName}</strong>
                <span className="account-domain">{account.serviceDomain}</span>
                <span className="detection-method">
                  {account.detectionMethod}
                </span>
              </div>
            ))}
          </div>
        </details>
      ) : null}

      {result.googleProfile ? (
        <div className="result-section">
          <h4>Google account profile</h4>
          <div className="google-profile">
            {result.googleProfile.displayName ? (
              <p>
                <strong>Name:</strong> {result.googleProfile.displayName}
              </p>
            ) : null}
            {result.googleProfile.gaiaId ? (
              <p>
                <strong>Gaia ID:</strong>{" "}
                <code>{result.googleProfile.gaiaId}</code>
              </p>
            ) : null}
            <p>
              <strong>Account type:</strong> {result.googleProfile.accountType}
              {result.googleProfile.workspaceDomain
                ? ` (${result.googleProfile.workspaceDomain})`
                : ""}
            </p>
            <p>
              <strong>Checked:</strong>{" "}
              {formatProfileTimestamp(result.googleProfile.checkedAt)}
            </p>
            {result.googleProfile.lastProfileEdit ? (
              <p>
                <strong>Last profile edit:</strong>{" "}
                {formatProfileTimestamp(result.googleProfile.lastProfileEdit)}
              </p>
            ) : null}
            {result.googleProfile.servicesActivated.length > 0 ? (
              <p>
                <strong>Activated services:</strong>{" "}
                {summarizeProfileValues(result.googleProfile.servicesActivated)}
              </p>
            ) : null}
            {result.googleProfile.otherUsernames.length > 0 ? (
              <p>
                <strong>Other usernames:</strong>{" "}
                {summarizeProfileValues(result.googleProfile.otherUsernames)}
              </p>
            ) : null}
            {result.googleProfile.calendarPublic ? (
              <p className="warning-text">
                Calendar is public — exposure level:{" "}
                {result.googleProfile.calendarExposureLevel}
              </p>
            ) : null}
            {result.googleProfile.mapsReviewsPublic ? (
              <p>
                <strong>Maps reviews:</strong> public
                {result.googleProfile.mapsReviewsCount !== null
                  ? ` (${result.googleProfile.mapsReviewsCount})`
                  : ""}
              </p>
            ) : null}
          </div>
        </div>
      ) : null}

      {result.pastes.length > 0 ? (
        <details className="email-result-disclosure">
          <summary>
            <span>Paste exposure records</span>
            <strong>{result.pastes.length}</strong>
          </summary>
          <div className="paste-list">
            {result.pastes.slice(0, 60).map((paste, index) => (
              <div key={`${paste.url}-${index}`} className="paste-card">
                <a href={paste.url} rel="noopener noreferrer" target="_blank">
                  {paste.title ?? paste.url}
                </a>
                <span className="paste-meta">
                  {paste.source}
                  {paste.date ? ` · ${paste.date}` : ""}
                </span>
              </div>
            ))}
            {result.pastes.length > 60 ? (
              <p className="coverage-legacy-note">
                Showing 60 of {result.pastes.length}. Exports contain the full
                result.
              </p>
            ) : null}
          </div>
        </details>
      ) : null}

      {result.gravatar ? (
        <div className="result-section">
          <h4>Gravatar profile</h4>
          <div className="gravatar-profile">
            {result.gravatar.displayName ? (
              <p>
                <strong>Name:</strong> {result.gravatar.displayName}
              </p>
            ) : null}
            {result.gravatar.aboutMe ? (
              <p>
                <strong>About:</strong> {result.gravatar.aboutMe}
              </p>
            ) : null}
            {result.gravatar.accounts.length > 0 ? (
              <div>
                <strong>Linked accounts:</strong>
                <ul>
                  {result.gravatar.accounts.map((account) => (
                    <li key={account.url}>
                      <a
                        href={account.url}
                        rel="noopener noreferrer"
                        target="_blank"
                      >
                        {account.platform}
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {result.exposure.recommendedActions.length > 0 ? (
        <div className="result-section">
          <h4>Recommended actions</h4>
          <ul className="actions-list">
            {result.exposure.recommendedActions.map((action) => (
              <li key={action}>{action}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {result.warnings.length > 0 ? (
        <details className="email-result-disclosure email-warning-disclosure">
          <summary>
            <span>Coverage warnings</span>
            <strong>{result.warnings.length}</strong>
          </summary>
          <ul className="warnings-list">
            {[...new Set(result.warnings)].map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

function summarizeBreaches(result: EmailReconResult) {
  const dataClasses = new Map<string, number>();
  let passwordBreaches = 0;
  let verified = 0;
  let latestDate: string | null = null;
  for (const breach of result.breaches) {
    if (breach.verified) verified += 1;
    if (
      breach.dataClasses.some((dataClass) =>
        dataClass.toLowerCase().includes("password"),
      )
    ) {
      passwordBreaches += 1;
    }
    if (breach.breachDate && (!latestDate || breach.breachDate > latestDate)) {
      latestDate = breach.breachDate;
    }
    for (const dataClass of breach.dataClasses) {
      dataClasses.set(dataClass, (dataClasses.get(dataClass) ?? 0) + 1);
    }
  }
  return {
    latestDate,
    passwordBreaches,
    topDataClasses: [...dataClasses.entries()]
      .sort(
        (left, right) =>
          right[1] - left[1] || left[0].localeCompare(right[0]),
      )
      .slice(0, 10),
    verified,
  };
}

function safeEmailFileName(value: string): string {
  return value.replace(/[^a-z0-9@._-]+/gi, "-").replace(/^-+|-+$/g, "");
}

function formatProfileTimestamp(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function summarizeProfileValues(values: string[], limit = 5): string {
  if (values.length <= limit) {
    return values.join(", ");
  }
  return `${values.slice(0, limit).join(", ")} +${values.length - limit} more`;
}

function downloadEmailFile(name: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}
