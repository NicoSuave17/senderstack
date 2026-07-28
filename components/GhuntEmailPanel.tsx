"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  createGhuntEmailJsonExport,
  ghuntEmailToCsv,
} from "@/lib/ghunt/export";
import {
  fetchGhuntBridgeHealth,
  fetchGhuntBridgeLookup,
  isGhuntBridgeConfigured,
  loadGhuntBridgeSettings,
  type GhuntBridgeHealth,
  type GhuntBridgeSettings,
} from "@/lib/ghunt/browser";
import type {
  GhuntEmailApiResponse,
  GhuntEmailHistoryItem,
  GhuntEmailLookupResult,
  GhuntGoogleProfile,
} from "@/lib/ghunt/types";

type Notice = {
  kind: "error" | "success";
  text: string;
};

type LookupStep = "checking-bridge" | "running-ghunt" | "saving";

type GhuntHistoryResponse = {
  history?: GhuntEmailHistoryItem[];
};

type GhuntEmailPanelProps = {
  initialRequest?: {
    email: string;
    id: number;
  } | null;
  onInitialRequestHandled?: (requestId: number) => void;
};

const STEP_LABELS: Record<LookupStep, string> = {
  "checking-bridge": "Checking your local GHunt connection",
  "running-ghunt": "GHunt is querying public Google surfaces",
  saving: "Saving the normalized GHunt result",
};

export function GhuntEmailPanel({
  initialRequest = null,
  onInitialRequestHandled,
}: GhuntEmailPanelProps = {}) {
  const [emailInput, setEmailInput] = useState("");
  const [checkingEmail, setCheckingEmail] = useState<string | null>(null);
  const [lookupStep, setLookupStep] = useState<LookupStep | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [result, setResult] = useState<GhuntEmailLookupResult | null>(null);
  const [history, setHistory] = useState<GhuntEmailHistoryItem[]>([]);
  const [settings, setSettings] = useState<GhuntBridgeSettings | null>(null);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [bridgeHealth, setBridgeHealth] = useState<GhuntBridgeHealth | null>(
    null,
  );
  const [bridgeError, setBridgeError] = useState<string | null>(null);
  const handledInitialRequestId = useRef<number | null>(null);

  const refreshHistory = useCallback(async (signal?: AbortSignal) => {
    const response = await fetch("/api/ghunt-email?history=1", {
      headers: { "cache-control": "no-store" },
      signal,
    });
    if (!response.ok) return;
    const payload = (await response.json()) as GhuntHistoryResponse;
    setHistory(payload.history ?? []);
  }, []);

  const checkBridge = useCallback(
    async (
      nextSettings: GhuntBridgeSettings,
      signal?: AbortSignal,
    ): Promise<GhuntBridgeHealth> => {
      setBridgeError(null);
      const health = await fetchGhuntBridgeHealth(nextSettings, signal);
      if (!health.installed) {
        throw new Error(
          "GHunt is not installed in this project. Open Account to finish setup.",
        );
      }
      if (!health.authenticated) {
        throw new Error(
          "GHunt is connected but not authenticated. Run the login command shown in Account.",
        );
      }
      setBridgeHealth(health);
      return health;
    },
    [],
  );

  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      const stored = loadGhuntBridgeSettings();
      setSettings(stored);
      setSettingsLoaded(true);
      if (stored && isGhuntBridgeConfigured(stored)) {
        void checkBridge(stored, controller.signal).catch((error: unknown) => {
          if (
            !(error instanceof DOMException && error.name === "AbortError")
          ) {
            setBridgeHealth(null);
            setBridgeError(
              error instanceof Error
                ? error.message
                : "The local GHunt bridge could not be reached.",
            );
          }
        });
      }
      void refreshHistory(controller.signal).catch(() => {
        // Saved history is supplemental; GHunt remains usable if history fails.
      });
    });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [checkBridge, refreshHistory]);

  const openHistory = useCallback(async (lookupId: string) => {
    try {
      const response = await fetch(
        `/api/ghunt-email?lookupId=${encodeURIComponent(lookupId)}`,
        { headers: { "cache-control": "no-store" } },
      );
      const payload = (await response.json().catch(() => ({}))) as
        | GhuntEmailApiResponse
        | { error?: string };
      if (!response.ok || !("result" in payload)) {
        throw new Error(
          "error" in payload && payload.error
            ? payload.error
            : "That GHunt result is unavailable.",
        );
      }
      setResult(payload.result);
      setNotice({
        kind: "success",
        text: `Opened the GHunt result saved ${formatDate(payload.result.lastCheckedAt)}.`,
      });
    } catch (error) {
      setNotice({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "That saved GHunt result is unavailable.",
      });
    }
  }, []);

  const checkEmail = useCallback(
    async (value: string) => {
      const email = value.trim().toLowerCase();
      if (!email || checkingEmail) return;

      const nextSettings = settings ?? loadGhuntBridgeSettings();
      setNotice(null);
      setResult(null);

      if (!nextSettings || !isGhuntBridgeConfigured(nextSettings)) {
        setNotice({
          kind: "error",
          text: "Connect and authenticate the local GHunt bridge in Account before running an email lookup.",
        });
        return;
      }

      setCheckingEmail(email);
      setLookupStep("checking-bridge");
      try {
        await checkBridge(nextSettings, AbortSignal.timeout(12_000));
        setLookupStep("running-ghunt");
        const bridgeLookup = await fetchGhuntBridgeLookup(
          nextSettings,
          email,
          AbortSignal.timeout(95_000),
        );

        setLookupStep("saving");
        const response = await fetch("/api/ghunt-email", {
          body: JSON.stringify({ email, lookup: bridgeLookup }),
          headers: { "content-type": "application/json" },
          method: "POST",
        });
        const payload = (await response.json().catch(() => ({}))) as
          | GhuntEmailApiResponse
          | { error?: string };
        if (!response.ok || !("result" in payload)) {
          throw new Error(
            "error" in payload && payload.error
              ? payload.error
              : `SenderStack returned HTTP ${response.status}.`,
          );
        }

        setResult(payload.result);
        void refreshHistory();
        setNotice({
          kind: "success",
          text:
            payload.result.status === "found"
              ? `GHunt found public Google evidence for ${email}.`
              : `GHunt completed the lookup but did not find a public Google account for ${email}.`,
        });
      } catch (error) {
        const message =
          error instanceof Error
            ? error.message
            : "GHunt could not complete the lookup.";
        setBridgeError(
          /bridge|authenticated|installed|network|fetch/i.test(message)
            ? message
            : null,
        );
        setNotice({
          kind: "error",
          text: message,
        });
      } finally {
        setCheckingEmail(null);
        setLookupStep(null);
      }
    },
    [checkBridge, checkingEmail, refreshHistory, settings],
  );

  useEffect(() => {
    if (
      !settingsLoaded ||
      !initialRequest ||
      handledInitialRequestId.current === initialRequest.id
    ) {
      return;
    }
    handledInitialRequestId.current = initialRequest.id;
    setEmailInput(initialRequest.email);
    onInitialRequestHandled?.(initialRequest.id);
    void checkEmail(initialRequest.email);
  }, [
    checkEmail,
    initialRequest,
    onInitialRequestHandled,
    settingsLoaded,
  ]);

  const bridgeReady =
    settings !== null &&
    isGhuntBridgeConfigured(settings) &&
    bridgeHealth?.authenticated === true;

  return (
    <div className="ghunt-email-panel">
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
            placeholder="person@company.com"
            spellCheck={false}
            suppressHydrationWarning
            type="email"
            value={emailInput}
          />
          <button
            disabled={!emailInput.trim() || checkingEmail !== null}
            type="submit"
          >
            {checkingEmail ? "Running GHunt…" : "Look up with GHunt"}
            <span aria-hidden="true">→</span>
          </button>
        </div>
      </form>

      <p className="scanner-hint">
        Email lookups use GHunt only. The request runs through your
        authenticated local GHunt profile; SenderStack stores the normalized
        public Google result and check dates, never your Google credentials.
      </p>

      <div
        className={
          bridgeReady
            ? "ghunt-bridge-banner ghunt-bridge-banner-ready"
            : "ghunt-bridge-banner"
        }
      >
        <div>
          <strong>
            {bridgeReady
              ? `GHunt connected · ${bridgeHealth.profileName}`
              : bridgeError
                ? "GHunt needs attention"
                : "Connect GHunt before lookup"}
          </strong>
          <p>
            {bridgeReady
              ? `Authenticated local bridge at ${settings.bridgeUrl}.`
              : bridgeError ??
                "Pair the local bridge and authenticate your Google account from Account."}
          </p>
        </div>
        <a href="/account">{bridgeReady ? "Manage GHunt" : "Connect GHunt"}</a>
      </div>

      {lookupStep ? (
        <div className="ghunt-lookup-progress" role="status">
          <span className="ghunt-lookup-spinner" aria-hidden="true" />
          <div>
            <strong>{STEP_LABELS[lookupStep]}</strong>
            <small>
              {lookupStep === "running-ghunt"
                ? "This can take up to 90 seconds while GHunt checks Google."
                : "Do not close the local bridge terminal."}
            </small>
          </div>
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
        <GhuntEmailHistory items={history} onSelect={openHistory} />
      ) : null}
      {result ? <GhuntEmailResultDisplay result={result} /> : null}
    </div>
  );
}

function GhuntEmailHistory({
  items,
  onSelect,
}: {
  items: GhuntEmailHistoryItem[];
  onSelect: (lookupId: string) => Promise<void>;
}) {
  return (
    <details className="ghunt-email-history">
      <summary>
        <span>Saved GHunt results</span>
        <strong>{items.length}</strong>
      </summary>
      <div className="ghunt-email-history-list">
        {items.map((item) => (
          <button
            key={item.lookupId}
            onClick={() => void onSelect(item.lookupId)}
            type="button"
          >
            <span>
              <strong>{item.email}</strong>
              <small>{formatDate(item.checkedAt)}</small>
            </span>
            <span className={`ghunt-result-state ghunt-result-${item.status}`}>
              {item.status}
            </span>
            <span>
              {item.displayName ??
                item.gaiaId ??
                item.accountType ??
                "No public profile"}
            </span>
          </button>
        ))}
      </div>
    </details>
  );
}

function GhuntEmailResultDisplay({
  result,
}: {
  result: GhuntEmailLookupResult;
}) {
  const profile = result.profile;
  return (
    <article className="ghunt-email-result">
      <header className="ghunt-result-header">
        <div className="ghunt-result-identity">
          {profile?.profilePhotoUrl ? (
            // GHunt returns a public Google-hosted profile image URL.
            // eslint-disable-next-line @next/next/no-img-element
            <img
              alt=""
              referrerPolicy="no-referrer"
              src={profile.profilePhotoUrl}
            />
          ) : (
            <span aria-hidden="true">
              {profile?.displayName?.slice(0, 1).toUpperCase() ?? "G"}
            </span>
          )}
          <div>
            <p className="section-kicker">GHunt email intelligence</p>
            <h3>{profile?.displayName ?? result.checkedEmail}</h3>
            {profile?.displayName ? <p>{result.checkedEmail}</p> : null}
          </div>
        </div>
        <div className={`ghunt-result-state ghunt-result-${result.status}`}>
          {result.status === "found" ? "Google account found" : "Not found"}
        </div>
      </header>

      <div className="ghunt-export-actions">
        <button
          onClick={() =>
            downloadFile(
              `${safeFileName(result.checkedEmail)}-ghunt.json`,
              JSON.stringify(createGhuntEmailJsonExport(result), null, 2),
              "application/json",
            )
          }
          type="button"
        >
          Export GHunt JSON
        </button>
        <button
          onClick={() =>
            downloadFile(
              `${safeFileName(result.checkedEmail)}-ghunt.csv`,
              ghuntEmailToCsv(result),
              "text/csv;charset=utf-8",
            )
          }
          type="button"
        >
          Export GHunt CSV
        </button>
      </div>

      <dl className="ghunt-date-strip">
        <div>
          <dt>Added to SenderStack</dt>
          <dd>{formatDate(result.firstSeenAt)}</dd>
        </div>
        <div>
          <dt>Last checked by SenderStack</dt>
          <dd>{formatDate(result.lastCheckedAt)}</dd>
        </div>
        <div>
          <dt>GHunt source checked</dt>
          <dd>{formatDate(result.sourceCheckedAt)}</dd>
        </div>
      </dl>

      {!profile ? (
        <div className="ghunt-empty-result">
          <strong>No public Google account was returned.</strong>
          <p>
            GHunt completed successfully. This does not prove the address does
            not exist; it means GHunt could not join it to a public Google
            identity using the currently available Google surfaces.
          </p>
        </div>
      ) : (
        <GhuntProfileSections profile={profile} />
      )}

      {result.warnings.length > 0 ? (
        <details className="ghunt-result-disclosure ghunt-warning-disclosure">
          <summary>
            <span>GHunt notes</span>
            <strong>{result.warnings.length}</strong>
          </summary>
          <ul className="ghunt-warning-list">
            {[...new Set(result.warnings)].map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </details>
      ) : null}
    </article>
  );
}

function GhuntProfileSections({ profile }: { profile: GhuntGoogleProfile }) {
  return (
    <>
      <section className="ghunt-result-section">
        <div className="ghunt-section-heading">
          <div>
            <p className="section-kicker">Identity</p>
            <h4>Google account record</h4>
          </div>
          <p>The core identity fields GHunt joined to this email.</p>
        </div>
        <div className="ghunt-evidence-grid">
          <EvidenceCard
            label="Gaia ID"
            meaning="Google's internal numeric account identifier and the join key used by GHunt."
            value={profile.gaiaId ?? "Not returned"}
            code
          />
          <EvidenceCard
            label="Account type"
            meaning="Whether GHunt identified a consumer account or a Google Workspace identity."
            value={
              profile.workspaceDomain
                ? `${profile.accountType} · ${profile.workspaceDomain}`
                : profile.accountType
            }
          />
          <EvidenceCard
            label="Last Google profile edit"
            meaning="The most recent profile update timestamp exposed by Google's People surface."
            value={
              profile.lastProfileEdit
                ? formatDate(profile.lastProfileEdit)
                : "Not returned"
            }
          />
          <EvidenceCard
            label="Google Chat identity"
            meaning="Organization and entity metadata exposed through Google Chat reachability."
            value={
              profile.chatCustomerId ??
              profile.chatEntityType ??
              "Not returned"
            }
          />
        </div>
      </section>

      <section className="ghunt-result-section">
        <div className="ghunt-section-heading">
          <div>
            <p className="section-kicker">Public Google surfaces</p>
            <h4>Service evidence</h4>
          </div>
          <p>Each card explains what GHunt observed and what it means.</p>
        </div>
        <div className="ghunt-service-grid">
          <ServiceCard
            title="Google Maps"
            state={mapsState(profile)}
            meaning="Public contribution totals associated with the Gaia ID. Counts are kept separate instead of merged."
          >
            <dl>
              <Metric label="Reviews" value={profile.maps.reviews} />
              <Metric label="Ratings" value={profile.maps.ratings} />
              <Metric label="Photos" value={profile.maps.photos} />
            </dl>
            {profile.maps.profileUrl ? (
              <a
                href={profile.maps.profileUrl}
                rel="noopener noreferrer"
                target="_blank"
              >
                Open public Maps profile
              </a>
            ) : null}
          </ServiceCard>

          <ServiceCard
            title="Google Calendar"
            state={
              profile.calendar.public
                ? `${profile.calendar.exposureLevel} · ${profile.calendar.eventsCount} events`
                : "No public calendar"
            }
            meaning="Public calendar metadata and the count of publicly retrievable events. Event contents are not copied into SenderStack."
          >
            <dl>
              <Metric label="Timezone" value={profile.calendar.timeZone} />
              <Metric label="Access" value={profile.calendar.accessRole} />
              <Metric label="Summary" value={profile.calendar.summary} />
            </dl>
            {profile.calendar.publicIcsUrl ? (
              <a
                href={profile.calendar.publicIcsUrl}
                rel="noopener noreferrer"
                target="_blank"
              >
                Open public ICS feed
              </a>
            ) : null}
          </ServiceCard>

          <ServiceCard
            title="Google Play Games"
            state={
              profile.playGames
                ? profile.playGames.public
                  ? "Public player profile"
                  : "Player record observed"
                : "No player profile"
            }
            meaning="A Play Games identity joined by GHunt to the same email address."
          >
            {profile.playGames ? (
              <dl>
                <Metric
                  label="Username"
                  value={
                    profile.playGames.username ??
                    profile.playGames.playerId
                  }
                />
                <Metric
                  label="Games"
                  value={profile.playGames.playedGamesCount}
                />
                <Metric
                  label="Achievements"
                  value={profile.playGames.achievementsCount}
                />
              </dl>
            ) : null}
          </ServiceCard>
        </div>
      </section>

      <details className="ghunt-result-disclosure">
        <summary>
          <span>Activated Google services</span>
          <strong>{profile.servicesActivated.length}</strong>
        </summary>
        <div>
          <p>
            Services that Google&apos;s reachability data associated with the
            public profile. An observed service does not reveal private content.
          </p>
          {profile.servicesActivated.length > 0 ? (
            <div className="ghunt-service-tags">
              {profile.servicesActivated.map((service) => (
                <span key={service}>{service}</span>
              ))}
            </div>
          ) : (
            <p>No activated-service list was returned.</p>
          )}
        </div>
      </details>
    </>
  );
}

function EvidenceCard({
  code = false,
  label,
  meaning,
  value,
}: {
  code?: boolean;
  label: string;
  meaning: string;
  value: string;
}) {
  return (
    <article>
      <span>{label}</span>
      {code ? <code>{value}</code> : <strong>{value}</strong>}
      <p>{meaning}</p>
    </article>
  );
}

function ServiceCard({
  children,
  meaning,
  state,
  title,
}: {
  children?: React.ReactNode;
  meaning: string;
  state: string;
  title: string;
}) {
  return (
    <article>
      <header>
        <h5>{title}</h5>
        <span>{state}</span>
      </header>
      <p>{meaning}</p>
      {children}
    </article>
  );
}

function Metric({
  label,
  value,
}: {
  label: string;
  value: number | string | null;
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value ?? "Not returned"}</dd>
    </div>
  );
}

function mapsState(profile: GhuntGoogleProfile): string {
  if (profile.maps.status === "blocked") return "Blocked by Google";
  if (profile.maps.status === "private") return "Private";
  if (profile.maps.status === "empty") return "No public contributions";
  if (profile.maps.public) {
    return `${profile.maps.totalContributions ?? 0} public contributions`;
  }
  return "No public Maps result";
}

function safeFileName(value: string): string {
  return value.replace(/[^a-z0-9@._-]+/gi, "-").replace(/^-+|-+$/g, "");
}

function formatDate(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function downloadFile(name: string, content: string, type: string) {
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
