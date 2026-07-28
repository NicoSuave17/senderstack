import type {
  GhuntBridgeLookupResponse,
  GhuntGoogleProfile,
} from "@/lib/ghunt/types";

export type GhuntBridgeSettings = {
  bridgeUrl: string;
  profileName: string;
  token: string;
};

export type GhuntBridgeHealth = {
  authenticated: boolean;
  binary: string;
  credsPath: string;
  installed: boolean;
  profileHome: string;
  profileName: string;
  service?: string;
};

export type { GhuntBridgeLookupResponse, GhuntGoogleProfile };

const STORAGE_KEY = "senderstack.ghunt.bridge";
const DEFAULT_BRIDGE_URL = "http://127.0.0.1:8787";
const DEFAULT_PROFILE_NAME = "default";
const LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

type LocalNetworkRequestInit = RequestInit & {
  targetAddressSpace: "local";
};

export function defaultGhuntBridgeSettings(): GhuntBridgeSettings {
  return {
    bridgeUrl: DEFAULT_BRIDGE_URL,
    profileName: DEFAULT_PROFILE_NAME,
    token: "",
  };
}

export function createGhuntPairingToken(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

export function normalizeGhuntBridgeUrl(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error("Bridge URL is required.");
  }

  const url = new URL(trimmed);
  const host = normalizeBridgeHostname(url.hostname);
  if (url.protocol !== "http:" || !LOCAL_HOSTS.has(host)) {
    throw new Error(
      "Use a local http://localhost or http://127.0.0.1 bridge URL.",
    );
  }

  return `${url.protocol}//${host}${url.port ? `:${url.port}` : ""}`;
}

export function normalizeGhuntProfileName(value: string): string {
  const trimmed = value.trim();
  if (!/^[A-Za-z0-9_-]{1,48}$/.test(trimmed)) {
    throw new Error(
      "Profile names must use 1-48 letters, numbers, underscores, or hyphens.",
    );
  }
  return trimmed;
}

export function loadGhuntBridgeSettings(): GhuntBridgeSettings | null {
  if (typeof window === "undefined") return null;
  const raw = window.localStorage.getItem(STORAGE_KEY);
  if (!raw) return null;

  try {
    const parsed = JSON.parse(raw) as Partial<GhuntBridgeSettings>;
    return sanitizeGhuntBridgeSettings(parsed);
  } catch {
    return null;
  }
}

export function saveGhuntBridgeSettings(
  settings: GhuntBridgeSettings,
): GhuntBridgeSettings {
  const normalized = sanitizeGhuntBridgeSettings(settings);
  if (typeof window !== "undefined") {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(normalized));
  }
  return normalized;
}

export function clearGhuntBridgeSettings(): void {
  if (typeof window !== "undefined") {
    window.localStorage.removeItem(STORAGE_KEY);
  }
}

export function isGhuntBridgeConfigured(settings: GhuntBridgeSettings): boolean {
  return settings.token.trim().length > 0;
}

export function ghuntBridgeHost(settings: GhuntBridgeSettings): string {
  return normalizeBridgeHostname(new URL(settings.bridgeUrl).hostname);
}

export function ghuntBridgePort(settings: GhuntBridgeSettings): string {
  return new URL(settings.bridgeUrl).port || "8787";
}

export function buildGhuntBridgeCommands(settings: GhuntBridgeSettings): {
  bridge: string;
  login: string;
} {
  const profileName = safeProfileName(settings.profileName);
  const token = settings.token.trim() || "<pairing-token>";
  const { host, port } = safeBridgeEndpoint(settings.bridgeUrl);

  return {
    bridge:
      `npm run ghunt:bridge -- --profile ${shellQuote(profileName)} ` +
      `--host ${shellQuote(host)} --port ${shellQuote(port)} ` +
      `--token ${shellQuote(token)}`,
    login: `npm run ghunt:login -- --profile ${shellQuote(profileName)}`,
  };
}

export async function fetchGhuntBridgeHealth(
  settings: GhuntBridgeSettings,
  signal?: AbortSignal,
): Promise<GhuntBridgeHealth> {
  const relayUrl = localGhuntRelayUrl(settings.bridgeUrl);
  const response = relayUrl
    ? await fetch(relayUrl, {
        headers: {
          authorization: `Bearer ${settings.token}`,
          "cache-control": "no-store",
        },
        signal,
      })
    : await fetchLocalGhuntBridge(
        new URL("/health", settings.bridgeUrl),
        {
          headers: {
            authorization: `Bearer ${settings.token}`,
            "cache-control": "no-store",
          },
          signal,
        },
      );
  const payload = (await response.json().catch(() => ({}))) as
    | GhuntBridgeHealth
    | { error?: string };
  if (!response.ok) {
    throw new Error(
      readBridgeError(payload) ?? `The GHunt bridge returned HTTP ${response.status}.`,
    );
  }
  return payload as GhuntBridgeHealth;
}

export async function fetchGhuntBridgeLookup(
  settings: GhuntBridgeSettings,
  email: string,
  signal?: AbortSignal,
): Promise<GhuntBridgeLookupResponse> {
  const relayUrl = localGhuntRelayUrl(settings.bridgeUrl);
  const response = relayUrl
    ? await fetch(relayUrl, {
        body: JSON.stringify({
          bridgeUrl: settings.bridgeUrl,
          email,
          token: settings.token,
        }),
        headers: { "content-type": "application/json" },
        method: "POST",
        signal,
      })
    : await fetchLocalGhuntBridge(
        new URL("/google-profile", settings.bridgeUrl),
        {
      body: JSON.stringify({ email }),
      headers: {
        authorization: `Bearer ${settings.token}`,
        "content-type": "application/json",
      },
      method: "POST",
      signal,
        },
      );

  const payload = (await response.json().catch(() => ({}))) as
    | GhuntBridgeLookupResponse
    | { error?: string; message?: string };
  if (!response.ok) {
    throw new Error(
      readBridgeError(payload) ?? `The GHunt bridge returned HTTP ${response.status}.`,
    );
  }

  return payload as GhuntBridgeLookupResponse;
}

export function createLocalGhuntRequestInit(
  init: RequestInit = {},
): LocalNetworkRequestInit {
  return {
    ...init,
    targetAddressSpace: "local",
  };
}

export function buildLocalGhuntRelayUrl(
  senderStackUrl: string,
  bridgeUrl: string,
): string | null {
  const senderStack = new URL(senderStackUrl);
  if (!LOCAL_HOSTS.has(normalizeBridgeHostname(senderStack.hostname))) {
    return null;
  }
  const relay = new URL("/api/ghunt-bridge", senderStack.origin);
  relay.searchParams.set("bridgeUrl", normalizeGhuntBridgeUrl(bridgeUrl));
  return relay.toString();
}

async function fetchLocalGhuntBridge(
  input: URL,
  init: RequestInit,
): Promise<Response> {
  try {
    return await fetch(input, createLocalGhuntRequestInit(init));
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error(
        "Your browser blocked access to the local GHunt bridge. Allow local network access for SenderStack, then test the bridge again.",
      );
    }
    throw error;
  }
}

function localGhuntRelayUrl(bridgeUrl: string): string | null {
  if (typeof window === "undefined") return null;
  return buildLocalGhuntRelayUrl(window.location.href, bridgeUrl);
}

function sanitizeGhuntBridgeSettings(
  settings: Partial<GhuntBridgeSettings>,
): GhuntBridgeSettings {
  return {
    bridgeUrl: normalizeGhuntBridgeUrl(
      settings.bridgeUrl ?? DEFAULT_BRIDGE_URL,
    ),
    profileName: normalizeGhuntProfileName(
      settings.profileName ?? DEFAULT_PROFILE_NAME,
    ),
    token: (settings.token ?? "").trim(),
  };
}

function safeProfileName(value: string): string {
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : DEFAULT_PROFILE_NAME;
}

function safeBridgeEndpoint(value: string): { host: string; port: string } {
  try {
    const url = new URL(value.trim() || DEFAULT_BRIDGE_URL);
    return {
      host: normalizeBridgeHostname(url.hostname),
      port: url.port || "8787",
    };
  } catch {
    return {
      host: "127.0.0.1",
      port: "8787",
    };
  }
}

function normalizeBridgeHostname(value: string): string {
  return value.replace(/^\[(.*)\]$/, "$1").toLowerCase();
}

function shellQuote(value: string): string {
  if (/^[A-Za-z0-9_./:=+-]+$/.test(value)) {
    return value;
  }
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

function readBridgeError(value: unknown): string | null {
  if (typeof value !== "object" || value === null) return null;
  const error = Reflect.get(value, "error");
  if (typeof error === "string" && error.trim()) {
    return error;
  }
  const message = Reflect.get(value, "message");
  if (typeof message === "string" && message.trim()) {
    return message;
  }
  return null;
}
