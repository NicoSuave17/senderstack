"use client";

import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  buildGhuntBridgeCommands,
  clearGhuntBridgeSettings,
  createGhuntPairingToken,
  defaultGhuntBridgeSettings,
  fetchGhuntBridgeHealth,
  isGhuntBridgeConfigured,
  loadGhuntBridgeSettings,
  saveGhuntBridgeSettings,
  type GhuntBridgeHealth,
  type GhuntBridgeSettings,
} from "@/lib/ghunt/browser";

type BridgeNotice = {
  kind: "error" | "success" | "info";
  text: string;
};

export function GhuntBridgePanel() {
  const [settings, setSettings] = useState<GhuntBridgeSettings>(
    defaultGhuntBridgeSettings(),
  );
  const [health, setHealth] = useState<GhuntBridgeHealth | null>(null);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [notice, setNotice] = useState<BridgeNotice | null>(null);
  const [copied, setCopied] = useState<"bridge" | "login" | "token" | null>(
    null,
  );

  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      const stored = loadGhuntBridgeSettings();
      if (!stored) return;
      setSettings(stored);
      if (stored.token.trim()) {
        setTesting(true);
        void fetchGhuntBridgeHealth(stored, controller.signal)
          .then((nextHealth) => {
            if (cancelled) return;
            setHealth(nextHealth);
            setNotice({
              kind: "success",
              text: `Connected to ${stored.bridgeUrl}. SenderStack can use this browser's local GHunt helper.`,
            });
          })
          .catch((error: unknown) => {
            if (
              cancelled ||
              (error instanceof DOMException && error.name === "AbortError")
            ) {
              return;
            }
            setHealth(null);
            setNotice({
              kind: "error",
              text:
                error instanceof Error
                  ? error.message
                  : "The GHunt bridge could not be reached.",
            });
          })
          .finally(() => {
            if (!cancelled) setTesting(false);
          });
      }
    });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, []);

  const commands = useMemo(
    () => buildGhuntBridgeCommands(settings),
    [settings],
  );

  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setNotice(null);
    try {
      const normalized = saveGhuntBridgeSettings(settings);
      setSettings(normalized);
      setNotice({
        kind: "success",
        text: "Bridge settings saved in this browser. Your Google session stays local.",
      });
      if (normalized.token) {
        await testBridge(normalized);
      }
    } catch (error) {
      setNotice({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "The GHunt bridge settings could not be saved.",
      });
    } finally {
      setSaving(false);
    }
  }

  async function testBridge(nextSettings = settings) {
    if (!isGhuntBridgeConfigured(nextSettings)) {
      setNotice({
        kind: "info",
        text: "Add a pairing token first, then test the bridge.",
      });
      return;
    }

    setTesting(true);
    setNotice(null);
    try {
      const nextHealth = await fetchGhuntBridgeHealth(
        nextSettings,
        AbortSignal.timeout(12_000),
      );
      setHealth(nextHealth);
      setNotice({
        kind: "success",
        text: `Connected to ${nextSettings.bridgeUrl}. SenderStack can use this browser's local GHunt helper.`,
      });
    } catch (error) {
      setHealth(null);
      setNotice({
        kind: "error",
        text:
          error instanceof Error
            ? error.message
            : "The GHunt bridge could not be reached.",
      });
    } finally {
      setTesting(false);
    }
  }

  async function copyToClipboard(value: string, kind: "bridge" | "login" | "token") {
    await navigator.clipboard.writeText(value);
    setCopied(kind);
    window.setTimeout(() => setCopied(null), 1200);
  }

  function updateSettings(partial: Partial<GhuntBridgeSettings>) {
    setSettings((current) => ({ ...current, ...partial }));
  }

  function generateToken() {
    updateSettings({ token: createGhuntPairingToken() });
    setNotice({
      kind: "info",
      text: "Pairing token generated. Use it when you start the local bridge.",
    });
  }

  function resetSettings() {
    clearGhuntBridgeSettings();
    setSettings(defaultGhuntBridgeSettings());
    setHealth(null);
    setNotice({
      kind: "info",
      text: "Local GHunt bridge settings cleared from this browser.",
    });
  }

  const statusLabel = isGhuntBridgeConfigured(settings)
    ? health?.authenticated
      ? "Bridge connected"
      : testing
        ? "Checking bridge"
        : "Ready to test"
    : "Needs pairing token";

  return (
    <article className="account-panel ghunt-panel">
      <div className="account-panel-heading">
        <div>
          <p className="section-kicker">GHunt email connector</p>
          <h2>Use your own Google account through GHunt</h2>
        </div>
        <span>{statusLabel}</span>
      </div>

      <div className="ghunt-panel-body">
        <section className="ghunt-panel-copy">
          <p>
            Pair a local GHunt bridge on the same machine as your browser.
            GHunt is SenderStack&apos;s only email lookup provider. SenderStack
            receives only normalized public Google evidence; your login stays
            on your device.
          </p>

          <ol className="ghunt-steps">
            <li>Set up GHunt locally and sign in with your own Google account.</li>
            <li>Generate a pairing token here and start the bridge with it.</li>
            <li>Test the bridge, then run email lookups from the main dashboard.</li>
            <li>SenderStack stores only the derived profile evidence and dates.</li>
          </ol>

          <div className="ghunt-command-stack">
            <div className="ghunt-command-header">
              <div>
                <strong>Local commands</strong>
                <p>Use these in the terminal on the same machine as the browser.</p>
              </div>
              <button
                onClick={() => void copyToClipboard(commands.login, "login")}
                type="button"
              >
                {copied === "login" ? "Copied" : "Copy login"}
              </button>
            </div>
            <code>{commands.login}</code>
            <code>{commands.bridge}</code>
            <div className="ghunt-command-actions">
              <button
                onClick={generateToken}
                type="button"
              >
                Generate token
              </button>
              <button
                onClick={() => void copyToClipboard(commands.bridge, "bridge")}
                type="button"
              >
                {copied === "bridge" ? "Copied" : "Copy bridge"}
              </button>
              <button
                onClick={() => void copyToClipboard(settings.token, "token")}
                type="button"
                disabled={!settings.token}
              >
                {copied === "token" ? "Copied" : "Copy token"}
              </button>
            </div>
          </div>

          <p className="ghunt-panel-note">
            If your machine&apos;s default Python is too old, the GHunt setup
            command bootstraps a compatible Python automatically with <code>uv</code>.
          </p>
        </section>

        <section className="ghunt-panel-form">
          <form onSubmit={saveSettings}>
            <label>
              Bridge URL
              <input
                inputMode="url"
                onChange={(event) =>
                  updateSettings({
                    bridgeUrl: event.target.value,
                  })
                }
                placeholder="http://127.0.0.1:8787"
                value={settings.bridgeUrl}
              />
            </label>
            <label>
              Profile name
              <input
                maxLength={48}
                onChange={(event) =>
                  updateSettings({
                    profileName: event.target.value,
                  })
                }
                placeholder="default"
                value={settings.profileName}
              />
            </label>
            <label>
              Pairing token
              <input
                autoComplete="off"
                onChange={(event) =>
                  updateSettings({
                    token: event.target.value,
                  })
                }
                placeholder="Paste the token from the bridge command"
                value={settings.token}
              />
            </label>

            <div className="ghunt-actions">
              <button disabled={saving} type="submit">
                {saving ? "Saving…" : "Save settings"}
              </button>
              <button
                disabled={testing}
                onClick={() => void testBridge()}
                type="button"
              >
                {testing ? "Testing…" : "Test bridge"}
              </button>
              <button onClick={resetSettings} type="button">
                Clear
              </button>
            </div>
          </form>

          <div className="ghunt-status-card" aria-live="polite">
            <div className="ghunt-status-row">
              <strong>Current status</strong>
              <span>
                {isGhuntBridgeConfigured(settings)
                  ? health?.authenticated
                    ? "Connected"
                    : testing
                      ? "Checking…"
                      : "Saved"
                  : "Not paired"}
              </span>
            </div>
            {health ? (
              <dl className="ghunt-status-dl">
                <div>
                  <dt>Profile</dt>
                  <dd>{health.profileName}</dd>
                </div>
                <div>
                  <dt>Installed</dt>
                  <dd>{health.installed ? "Yes" : "No"}</dd>
                </div>
                <div>
                  <dt>Authenticated</dt>
                  <dd>{health.authenticated ? "Yes" : "No"}</dd>
                </div>
                <div>
                  <dt>Bridge</dt>
                  <dd>{health.profileHome}</dd>
                </div>
              </dl>
            ) : (
              <p>
                Save your pairing token, start the local bridge, and run a test
                to verify the browser can talk to it.
              </p>
            )}
          </div>

          {notice ? (
            <p className={`ghunt-notice ghunt-notice-${notice.kind}`}>
              {notice.text}
            </p>
          ) : null}
        </section>
      </div>
    </article>
  );
}
