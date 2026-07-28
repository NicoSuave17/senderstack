"use client";
/* eslint-disable @next/next/no-html-link-for-pages */

import { useEffect, useState } from "react";
import type { ApiKeySummary } from "@/lib/auth/api-keys";
import type { SessionUser } from "@/lib/auth/session";
import { GhuntBridgePanel } from "@/components/GhuntBridgePanel";

type SessionResponse = {
  authenticated: boolean;
  error?: string;
  user: SessionUser | null;
};

type ApiKeysResponse = {
  apiKey?: ApiKeySummary;
  apiKeys?: ApiKeySummary[];
  error?: string;
  secret?: string;
};

export function AccountDashboard({
  initialError = null,
}: {
  initialError?: string | null;
}) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [apiKeys, setApiKeys] = useState<ApiKeySummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [name, setName] = useState("Claude Code");
  const [expiresInDays, setExpiresInDays] = useState("90");
  const [newSecret, setNewSecret] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(() =>
    initialError ? oauthErrorMessage(initialError) : null,
  );

  useEffect(() => {
    let cancelled = false;
    void fetchSession()
      .then(async (session) => {
        if (cancelled) return;
        setUser(session.user);
        if (session.authenticated) {
          setApiKeys(await fetchApiKeys());
        }
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setMessage(
            error instanceof Error
              ? error.message
              : "The account could not be loaded.",
          );
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function createKey(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setMessage(null);
    setNewSecret(null);
    try {
      const response = await fetch("/api/account/api-keys", {
        body: JSON.stringify({
          expiresInDays:
            expiresInDays === "never" ? null : Number(expiresInDays),
          name,
        }),
        headers: { "content-type": "application/json" },
        method: "POST",
      });
      const payload = (await response.json()) as ApiKeysResponse;
      if (!response.ok || !payload.apiKey || !payload.secret) {
        throw new Error(payload.error ?? "The API key could not be created.");
      }
      const createdKey = payload.apiKey;
      setApiKeys((current) => [createdKey, ...current]);
      setNewSecret(payload.secret);
      setName("");
      setMessage(
        "API key created. Copy it now—the secret will not be shown again.",
      );
    } catch (error) {
      setMessage(
        error instanceof Error
          ? error.message
          : "The API key could not be created.",
      );
    } finally {
      setSaving(false);
    }
  }

  async function revokeKey(id: string) {
    setMessage(null);
    const response = await fetch(
      `/api/account/api-keys/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    );
    const payload = (await response.json()) as { error?: string };
    if (!response.ok) {
      setMessage(payload.error ?? "The API key could not be revoked.");
      return;
    }
    setApiKeys((current) =>
      current.map((key) =>
        key.id === id
          ? { ...key, revokedAt: new Date().toISOString() }
          : key,
      ),
    );
    setMessage("API key revoked.");
  }

  async function signOut() {
    const response = await fetch("/api/auth/session", { method: "DELETE" });
    if (response.ok) window.location.assign("/account");
  }

  if (loading) {
    return (
      <AccountShell>
        <div className="account-loading" role="status">
          Loading account security…
        </div>
      </AccountShell>
    );
  }

  if (!user) {
    return (
      <AccountShell>
        <section className="account-signin">
          <p className="eyebrow">
            <span className="eyebrow-dot" aria-hidden="true" />
            Developer access
          </p>
          <h1>Bring domain intelligence into your tools.</h1>
          <p>
            Sign in with GitHub to create revocable SenderStack API keys. No
            GitHub access token is retained after your identity is verified.
          </p>
          <a
            className="github-signin"
            href="/api/auth/github/start?redirectTo=%2Faccount"
          >
            <span aria-hidden="true">GH</span>
            Continue with GitHub
          </a>
          {message ? <p className="account-message">{message}</p> : null}
        </section>
      </AccountShell>
    );
  }

  return (
    <AccountShell>
      <section className="account-heading">
        <div>
          <p className="eyebrow">
            <span className="eyebrow-dot" aria-hidden="true" />
            Developer account
          </p>
          <h1>API access with an audit trail.</h1>
          <p>
            Create a key for each tool or environment, then revoke it without
            disrupting your other integrations.
          </p>
        </div>
        <div className="account-identity">
          {user.avatarUrl ? (
            // GitHub avatars are user-selected remote URLs; avoid proxying them.
            // eslint-disable-next-line @next/next/no-img-element
            <img alt="" height="48" src={user.avatarUrl} width="48" />
          ) : (
            <span aria-hidden="true">{user.githubLogin.slice(0, 2)}</span>
          )}
          <div>
            <strong>{user.name ?? user.githubLogin}</strong>
            <small>@{user.githubLogin}</small>
          </div>
          <button onClick={() => void signOut()} type="button">
            Sign out
          </button>
        </div>
      </section>

      <section className="account-grid">
        <article className="account-panel">
          <div className="account-panel-heading">
            <div>
              <p className="section-kicker">New credential</p>
              <h2>Generate an API key</h2>
            </div>
            <span>Shown once</span>
          </div>
          <form className="api-key-form" onSubmit={createKey}>
            <label>
              Key name
              <input
                maxLength={80}
                onChange={(event) => setName(event.target.value)}
                placeholder="Codex on MacBook"
                required
                value={name}
              />
            </label>
            <label>
              Expires
              <select
                onChange={(event) => setExpiresInDays(event.target.value)}
                value={expiresInDays}
              >
                <option value="30">30 days</option>
                <option value="90">90 days</option>
                <option value="180">180 days</option>
                <option value="365">1 year</option>
                <option value="never">Never</option>
              </select>
            </label>
            <button disabled={saving || name.trim().length < 2} type="submit">
              {saving ? "Generating…" : "Generate key"}
            </button>
          </form>
          {newSecret ? (
            <div className="api-secret" role="status">
              <div>
                <strong>Copy this key now</strong>
                <small>SenderStack stores only its cryptographic hash.</small>
              </div>
              <code>{newSecret}</code>
              <button
                onClick={() => void navigator.clipboard.writeText(newSecret)}
                type="button"
              >
                Copy key
              </button>
            </div>
          ) : null}
          {message ? <p className="account-message">{message}</p> : null}
        </article>

        <article className="account-panel">
          <div className="account-panel-heading">
            <div>
              <p className="section-kicker">Credentials</p>
              <h2>Your API keys</h2>
            </div>
            <span>{apiKeys.filter((key) => !key.revokedAt).length} active</span>
          </div>
          {apiKeys.length > 0 ? (
            <div className="api-key-list">
              {apiKeys.map((key) => (
                <div className="api-key-row" key={key.id}>
                  <div>
                    <strong>{key.name}</strong>
                    <code>{key.keyPrefix}••••••••</code>
                  </div>
                  <dl>
                    <div>
                      <dt>Created</dt>
                      <dd>{formatDate(key.createdAt)}</dd>
                    </div>
                    <div>
                      <dt>Last used</dt>
                      <dd>{formatDate(key.lastUsedAt)}</dd>
                    </div>
                    <div>
                      <dt>Expires</dt>
                      <dd>{formatDate(key.expiresAt)}</dd>
                    </div>
                  </dl>
                  {key.revokedAt ? (
                    <span className="key-revoked">Revoked</span>
                  ) : (
                    <button
                      onClick={() => void revokeKey(key.id)}
                      type="button"
                    >
                      Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="account-empty">
              No API keys yet. Generate one for Claude Code, Codex, or your own
              integration.
            </div>
          )}
        </article>

        <GhuntBridgePanel />
      </section>
    </AccountShell>
  );
}

function AccountShell({ children }: { children: React.ReactNode }) {
  return (
    <main className="app-shell">
      <header className="site-header">
        <a className="wordmark" href="/">
          <span className="wordmark-mark" aria-hidden="true">
            S/
          </span>
          <span>SenderStack</span>
        </a>
        <nav className="header-actions" aria-label="Account navigation">
          <a href="/docs">API docs</a>
          <a href="/">Domain scanner</a>
        </nav>
      </header>
      <div className="account-shell">{children}</div>
    </main>
  );
}

async function fetchSession(): Promise<SessionResponse> {
  const response = await fetch("/api/auth/session", { cache: "no-store" });
  const payload = (await response.json()) as SessionResponse;
  if (!response.ok) {
    throw new Error(payload.error ?? "The account session could not be loaded.");
  }
  return payload;
}

async function fetchApiKeys(): Promise<ApiKeySummary[]> {
  const response = await fetch("/api/account/api-keys", {
    cache: "no-store",
  });
  const payload = (await response.json()) as ApiKeysResponse;
  if (!response.ok) {
    throw new Error(payload.error ?? "API keys could not be loaded.");
  }
  return payload.apiKeys ?? [];
}

function formatDate(value: string | null): string {
  return value
    ? new Intl.DateTimeFormat("en", {
        dateStyle: "medium",
      }).format(new Date(value))
    : "Never";
}

function oauthErrorMessage(code: string): string {
  const messages: Record<string, string> = {
    access_denied: "GitHub sign-in was cancelled.",
    "github-callback-failed":
      "GitHub sign-in could not be completed. Please try again.",
    "github-callback-invalid":
      "GitHub returned an incomplete sign-in response. Please try again.",
    "github-not-configured":
      "GitHub sign-in is not configured in this environment yet.",
    "github-start-failed":
      "GitHub sign-in could not be started. Please try again.",
  };
  return messages[code] ?? "GitHub sign-in could not be completed.";
}
