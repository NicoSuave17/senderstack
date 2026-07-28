#!/usr/bin/env node

import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { spawn, spawnSync, type SpawnOptions } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import {
  access,
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type {
  CalendarExposureLevel,
  GoogleAccountProfile,
} from "../../lib/email-recon/types";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const PROJECT_ROOT = resolve(dirname(SCRIPT_PATH), "..", "..");
const GHUNT_ROOT = join(PROJECT_ROOT, ".senderstack", "ghunt");
const GHUNT_PROFILES_ROOT = join(GHUNT_ROOT, "profiles");
const GHUNT_VENV_ROOT = join(GHUNT_ROOT, "venv");
const GHUNT_VERSION = "2.3.4";
const DEFAULT_PROFILE_NAME = "default";
const DEFAULT_BRIDGE_HOST = "127.0.0.1";
const DEFAULT_BRIDGE_PORT = 8787;
const GHUNT_TIMEOUT_MS = 90_000;

type PythonCandidate = {
  args: string[];
  command: string;
};

type PythonVersion = {
  major: number;
  minor: number;
  patch: number;
};

type GhuntRunResult = {
  code: number;
  stderr: string;
  stdout: string;
  timedOut: boolean;
};

type GhuntLookupStatus = "found" | "not-found";

type GhuntLookupResult = {
  checkedAt: string;
  profile: GoogleAccountProfile | null;
  status: GhuntLookupStatus;
  warnings: string[];
};

type BridgeOptions = {
  host: string;
  port: number;
  profileName: string;
  token: string;
};

type LookupOptions = {
  profileName: string;
  timeoutMs?: number;
};

type JsonShape = Record<string, unknown>;

void main().catch((error: unknown) => {
  const message = error instanceof Error ? error.stack ?? error.message : String(error);
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
});

export async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);

  switch (command) {
    case undefined:
    case "-h":
    case "--help":
      printHelp();
      return;
    case "setup":
      await setupGhunt();
      return;
    case "status":
      await statusCommand(rest);
      return;
    case "login":
      await loginCommand(rest);
      return;
    case "email":
      await moduleCommand("email", rest);
      return;
    case "gaia":
      await moduleCommand("gaia", rest);
      return;
    case "drive":
      await moduleCommand("drive", rest);
      return;
    case "geolocate":
      await moduleCommand("geolocate", rest);
      return;
    case "spiderdal":
      await moduleCommand("spiderdal", rest);
      return;
    case "bridge":
      await bridgeCommand(rest);
      return;
    default:
      throw new Error(`Unknown GHunt command: ${command}\n\n${helpText()}`);
  }
}

export function validateProfileName(name: string): string {
  const trimmed = name.trim();
  if (!/^[A-Za-z0-9_-]{1,48}$/.test(trimmed)) {
    throw new Error(
      "Profile names must use 1-48 characters from A-Z, a-z, 0-9, underscore, or hyphen.",
    );
  }
  return trimmed;
}

export function resolveProfileHome(profileName = DEFAULT_PROFILE_NAME): string {
  const safeProfileName = validateProfileName(profileName);
  return join(GHUNT_PROFILES_ROOT, safeProfileName);
}

export function resolveCredsPath(profileName = DEFAULT_PROFILE_NAME): string {
  return join(resolveProfileHome(profileName), ".malfrats", "ghunt", "creds.m");
}

export function resolveVenvPython(): string {
  if (process.platform === "win32") {
    return join(GHUNT_VENV_ROOT, "Scripts", "python.exe");
  }
  return join(GHUNT_VENV_ROOT, "bin", "python");
}

export function resolveVenvGhunt(): string {
  if (process.platform === "win32") {
    return join(GHUNT_VENV_ROOT, "Scripts", "ghunt.exe");
  }
  return join(GHUNT_VENV_ROOT, "bin", "ghunt");
}

export function buildGhuntEnv(profileName = DEFAULT_PROFILE_NAME): NodeJS.ProcessEnv {
  const profileHome = resolveProfileHome(profileName);
  const configHome = join(profileHome, ".config");
  const cacheHome = join(profileHome, ".cache");

  return {
    APPDATA: process.platform === "win32" ? join(profileHome, "AppData", "Roaming") : undefined,
    ALL_PROXY: process.env.ALL_PROXY,
    CAAS_ARTIFACTORY_CARGO_REGISTRY: process.env.CAAS_ARTIFACTORY_CARGO_REGISTRY,
    CI: process.env.CI,
    COLORTERM: process.env.COLORTERM,
    HOME: profileHome,
    HTTPS_PROXY: process.env.HTTPS_PROXY,
    HTTP_PROXY: process.env.HTTP_PROXY,
    LANG: process.env.LANG ?? "en_US.UTF-8",
    LC_ALL: process.env.LC_ALL ?? process.env.LANG ?? "en_US.UTF-8",
    LOCALAPPDATA:
      process.platform === "win32"
        ? join(profileHome, "AppData", "Local")
        : undefined,
    NO_PROXY: process.env.NO_PROXY,
    PATH: process.env.PATH ?? "",
    PIP_DISABLE_PIP_VERSION_CHECK: "1",
    PIP_NO_INPUT: "1",
    PYTHONUNBUFFERED: "1",
    REQUESTS_CA_BUNDLE: process.env.REQUESTS_CA_BUNDLE,
    SSL_CERT_DIR: process.env.SSL_CERT_DIR,
    SSL_CERT_FILE: process.env.SSL_CERT_FILE,
    TERM: process.env.TERM,
    USERPROFILE: profileHome,
    XDG_CACHE_HOME: cacheHome,
    XDG_CONFIG_HOME: configHome,
  };
}

export function createGhuntLoginArgs(clean = false): string[] {
  return clean ? ["login", "--clean"] : ["login"];
}

export function createGhuntEmailArgs(email: string, jsonPath?: string): string[] {
  const args = ["email", email];
  if (jsonPath) {
    args.push("--json", jsonPath);
  }
  return args;
}

export async function setupGhunt(): Promise<void> {
  await ensureDirectory(GHUNT_ROOT);
  await ensureDirectory(GHUNT_PROFILES_ROOT);

  const venvPython = resolveVenvPython();
  const uv = findUvCandidate();
  const existingVersion = (await fileExists(venvPython))
    ? probePythonVersion(venvPython)
    : null;
  const needsRebuild =
    !existingVersion || !isPythonVersionAtLeast(existingVersion, 3, 10);

  if (needsRebuild) {
    if (await fileExists(GHUNT_VENV_ROOT)) {
      await rm(GHUNT_VENV_ROOT, { force: true, recursive: true });
    }

    const python = tryFindPythonCandidate();
    if (python) {
      await runProcess(
        python.command,
        [...python.args, "-m", "venv", GHUNT_VENV_ROOT],
        {
          env: process.env,
          stdio: "inherit",
        },
      );
    } else {
      if (!uv) {
        throw new Error(
          "GHunt requires Python 3.10+ or uv. Set GHUNT_PYTHON to a valid interpreter, or install uv to bootstrap the environment.",
        );
      }

      await runProcess(
        uv.command,
        [...uv.args, "venv", "--python", "3.11", GHUNT_VENV_ROOT],
        {
          env: process.env,
          stdio: "inherit",
        },
      );
    }
  }

  if (uv) {
    await runProcess(
      uv.command,
      [
        ...uv.args,
        "pip",
        "install",
        "--python",
        venvPython,
        `ghunt==${GHUNT_VERSION}`,
      ],
      {
        env: process.env,
        stdio: "inherit",
      },
    );
  } else {
    await runProcess(
      venvPython,
      ["-m", "pip", "install", "--disable-pip-version-check", "--upgrade", "pip"],
      {
        env: process.env,
        stdio: "inherit",
      },
    );
    await runProcess(
      venvPython,
      ["-m", "pip", "install", "--disable-pip-version-check", `ghunt==${GHUNT_VERSION}`],
      {
        env: process.env,
        stdio: "inherit",
      },
    );
  }

  process.stdout.write(
    `GHunt ${GHUNT_VERSION} is ready at ${resolveVenvGhunt()}\n`,
  );
}

export async function runGhuntCommand(
  args: string[],
  options: {
    capture?: boolean;
    env?: NodeJS.ProcessEnv;
    timeoutMs?: number;
  } = {},
): Promise<GhuntRunResult> {
  const ghuntBinary = resolveVenvGhunt();
  await assertGhuntInstalled();

  return spawnProcess(ghuntBinary, args, {
    capture: options.capture ?? false,
    env: options.env ?? buildGhuntEnv(),
    timeoutMs: options.timeoutMs,
  });
}

export async function runGhuntLogin(
  profileName = DEFAULT_PROFILE_NAME,
  clean = false,
): Promise<void> {
  await ensureProfileHome(profileName);
  await runGhuntCommand(createGhuntLoginArgs(clean), {
    env: buildGhuntEnv(profileName),
  });
}

export async function runGhuntEmailLookup(
  email: string,
  options: LookupOptions,
): Promise<GhuntLookupResult> {
  const profileName = validateProfileName(options.profileName);
  const checkedAt = new Date().toISOString();
  const tempDir = await mkdtemp(join(tmpdir(), "senderstack-ghunt-"));
  const jsonPath = join(tempDir, "email.json");

  try {
    await ensureProfileHome(profileName);
    await assertGhuntInstalled();

    const result = await spawnProcess(
      resolveVenvGhunt(),
      createGhuntEmailArgs(email, jsonPath),
      {
        capture: true,
        env: buildGhuntEnv(profileName),
        timeoutMs: options.timeoutMs ?? GHUNT_TIMEOUT_MS,
      },
    );

    if (result.code !== 0) {
      throw new Error(
        `GHunt email lookup failed with exit code ${result.code}.\n${formatProcessFailure(result)}`,
      );
    }

    if (!(await fileExists(jsonPath))) {
      return {
        checkedAt,
        profile: null,
        status: "not-found",
        warnings: extractGhuntWarnings(result.stdout, result.stderr),
      };
    }

    const raw = await readFile(jsonPath, "utf8");
    const parsed = JSON.parse(raw) as JsonShape;
    const normalized = normalizeGhuntEmailExport(parsed, email, checkedAt);
    normalized.warnings.push(
      ...extractGhuntWarnings(result.stdout, result.stderr),
    );
    return normalized;
  } finally {
    await rm(tempDir, { force: true, recursive: true });
  }
}

export async function getGhuntStatus(
  profileName = DEFAULT_PROFILE_NAME,
): Promise<{
  authenticated: boolean;
  binary: string;
  credsPath: string;
  installed: boolean;
  profileHome: string;
  profileName: string;
}> {
  const normalizedProfile = validateProfileName(profileName);
  const binary = resolveVenvGhunt();
  const credsPath = resolveCredsPath(normalizedProfile);
  const installed = await fileExists(binary);
  const authenticated = installed && (await fileExists(credsPath));
  return {
    authenticated,
    binary,
    credsPath,
    installed,
    profileHome: resolveProfileHome(normalizedProfile),
    profileName: normalizedProfile,
  };
}

export function normalizeGhuntEmailExport(
  payload: unknown,
  email: string,
  checkedAt = new Date().toISOString(),
): GhuntLookupResult {
  const root = asRecord(payload);
  if (!root) {
    return {
      checkedAt,
      profile: null,
      status: "not-found",
      warnings: ["GHunt returned an empty export."],
    };
  }

  const container = findProfileContainer(root);
  if (!container) {
    return {
      checkedAt,
      profile: null,
      status: "not-found",
      warnings: ["GHunt did not find a public Google profile."],
    };
  }

  const profileData = asRecord(container.profile);
  if (!profileData) {
    return {
      checkedAt,
      profile: null,
      status: "not-found",
      warnings: ["GHunt returned an unexpected profile export."],
    };
  }

  const personId = readString(profileData, "personId");
  const names = asRecord(profileData.names);
  const profileName = asRecord(names?.PROFILE);
  const photos = asRecord(profileData.profilePhotos);
  const profilePhoto = asRecord(photos?.PROFILE);
  const sourceIds = asRecord(profileData.sourceIds);
  const profileSource = asRecord(sourceIds?.PROFILE);
  const extendedData = asRecord(profileData.extendedData);
  const gplusData = asRecord(extendedData?.gplusData);
  const inAppReachability = asRecord(profileData.inAppReachability);
  const reachabilityProfile = asRecord(inAppReachability?.PROFILE);
  const maps = asRecord(container.maps);
  const mapsStats = asRecord(maps?.stats);
  const calendar = asRecord(container.calendar);
  const calendarDetails = asRecord(calendar?.details);
  const calendarEvents = asRecord(calendar?.events);
  const eventItems = asArray(calendarEvents?.items);
  const servicesActivated = uniqueStrings(asArray(reachabilityProfile?.apps).flatMap((value) =>
    typeof value === "string" ? [value] : [],
  ));
  const mapCount = sumMapStats(mapsStats);
  const enterprise = readBoolean(gplusData, "isEntrepriseUser");
  const profile: GoogleAccountProfile = {
    email,
    gaiaId: personId,
    displayName: readString(profileName, "fullname"),
    profilePhotoUrl:
      profilePhoto && !readBoolean(profilePhoto, "isDefault")
        ? readString(profilePhoto, "url")
        : null,
    accountType: enterprise ? "workspace" : personId ? "consumer" : "unknown",
    workspaceDomain: enterprise ? emailDomain(email) : null,
    servicesActivated,
    youtubeChannelUrl: null,
    mapsReviewsPublic: mapsStats !== null,
    mapsReviewsCount: mapCount,
    calendarPublic: calendarDetails !== null || eventItems.length > 0,
    calendarExposureLevel: calendarExposureFrom(calendarDetails, eventItems),
    lastProfileEdit: readString(profileSource, "lastUpdated"),
    otherUsernames: [],
    checkedAt,
  };

  return {
    checkedAt,
    profile,
    status: "found",
    warnings: [],
  };
}

export function helpText(): string {
  return `Usage:
  ghunt setup
  ghunt status [--profile <name>]
  ghunt login [--profile <name>] [--clean]
  ghunt email <email> [--profile <name>] [--json <path>|-]
  ghunt gaia <gaia-id> [--profile <name>] [--json <path>|-]
  ghunt drive <file-id> [--profile <name>] [--json <path>|-]
  ghunt geolocate --bssid <bssid> [--profile <name>] [--json <path>|-]
  ghunt geolocate --file <path> [--profile <name>] [--json <path>|-]
  ghunt spiderdal [-p <package> -f <fingerprint>] [-u <url>] [-s] [--profile <name>] [--json <path>|-]
  ghunt bridge [--profile <name>] [--host <host>] [--port <port>] [--token <token>]

Local storage:
  Credentials live under .senderstack/ghunt/profiles/<profile>/
  The bridge expects the same bearer token as BACKEND_AUTH_TOKEN.`;
}

function printHelp(): void {
  process.stdout.write(`${helpText()}\n`);
}

async function statusCommand(argv: string[]): Promise<void> {
  const { profileName, jsonPath } = parseStatusArgs(argv);
  const status = await getGhuntStatus(profileName);
  if (jsonPath) {
    await writeJsonOutput(jsonPath, status);
    return;
  }

  const lines = [
    `Profile: ${status.profileName}`,
    `Installed: ${status.installed ? "yes" : "no"}`,
    `Authenticated: ${status.authenticated ? "yes" : "no"}`,
    `Profile home: ${status.profileHome}`,
    `Creds file: ${status.credsPath}`,
    `Ghunt binary: ${status.binary}`,
  ];
  process.stdout.write(`${lines.join("\n")}\n`);
}

async function loginCommand(argv: string[]): Promise<void> {
  const { profileName, clean } = parseLoginArgs(argv);
  await runGhuntLogin(profileName, clean);
}

async function moduleCommand(
  moduleName: "email" | "gaia" | "drive" | "geolocate" | "spiderdal",
  argv: string[],
): Promise<void> {
  const parsed = parseModuleArgs(moduleName, argv);

  if (moduleName === "email") {
    const email = parsed.positionals[0];
    if (!email) {
      throw new Error("ghunt email requires an email address.");
    }
    await ensureProfileHome(parsed.profileName);
    if (parsed.jsonPath === "-") {
      await runModuleWithTempJson(
        createGhuntEmailArgs(email),
        parsed.profileName,
      );
      return;
    }
    const args = createGhuntEmailArgs(email, parsed.jsonPath ?? undefined);
    await runGhuntCommand(args, {
      env: buildGhuntEnv(parsed.profileName),
    });
    return;
  }

  if (moduleName === "gaia") {
    const gaiaId = parsed.positionals[0];
    if (!gaiaId) {
      throw new Error("ghunt gaia requires a Gaia ID.");
    }
    if (parsed.jsonPath === "-") {
      await runModuleWithTempJson(
        ["gaia", gaiaId],
        parsed.profileName,
      );
      return;
    }
    if (!parsed.jsonPath) {
      await runGhuntCommand(["gaia", gaiaId], {
        env: buildGhuntEnv(parsed.profileName),
      });
      return;
    }
    await runGhuntCommand(["gaia", gaiaId, "--json", parsed.jsonPath], {
      env: buildGhuntEnv(parsed.profileName),
    });
    return;
  }

  if (moduleName === "drive") {
    const fileId = parsed.positionals[0];
    if (!fileId) {
      throw new Error("ghunt drive requires a file ID.");
    }
    if (parsed.jsonPath === "-") {
      await runModuleWithTempJson(
        ["drive", fileId],
        parsed.profileName,
      );
      return;
    }
    if (!parsed.jsonPath) {
      await runGhuntCommand(["drive", fileId], {
        env: buildGhuntEnv(parsed.profileName),
      });
      return;
    }
    await runGhuntCommand(["drive", fileId, "--json", parsed.jsonPath], {
      env: buildGhuntEnv(parsed.profileName),
    });
    return;
  }

  if (moduleName === "geolocate") {
    if (parsed.jsonPath === "-") {
      await runModuleWithTempJson(
        ["geolocate", ...parsed.passThrough],
        parsed.profileName,
      );
      return;
    }
    if (!parsed.jsonPath) {
      const args = ["geolocate", ...parsed.passThrough];
      await runGhuntCommand(args, {
        env: buildGhuntEnv(parsed.profileName),
      });
      return;
    }
    const args = ["geolocate", ...parsed.passThrough, "--json", parsed.jsonPath];
    await runGhuntCommand(args, {
      env: buildGhuntEnv(parsed.profileName),
    });
    return;
  }

  if (!parsed.jsonPath) {
    await runGhuntCommand(["spiderdal", ...parsed.passThrough], {
      env: buildGhuntEnv(parsed.profileName),
    });
    return;
  }
  if (parsed.jsonPath === "-") {
    await runModuleWithTempJson(
      ["spiderdal", ...parsed.passThrough],
      parsed.profileName,
    );
    return;
  }
  await runGhuntCommand(["spiderdal", ...parsed.passThrough, "--json", parsed.jsonPath], {
    env: buildGhuntEnv(parsed.profileName),
  });
}

async function bridgeCommand(argv: string[]): Promise<void> {
  const { host, port, profileName, token } = parseBridgeArgs(argv);
  await ensureProfileHome(profileName);
  await assertGhuntInstalled();

  const server = createServer(async (request, response) => {
    try {
      await handleBridgeRequest(request, response, {
        host,
        port,
        profileName,
        token,
      });
    } catch (error) {
      sendJson(
        response,
        500,
        {
          error:
            error instanceof Error
              ? error.message
              : "The GHunt bridge could not complete the request.",
        },
      );
    }
  });

  server.listen(port, host, () => {
    process.stdout.write(
      `GHunt bridge listening on http://${host}:${port} using profile "${profileName}"\n`,
    );
  });
}

async function handleBridgeRequest(
  request: IncomingMessage,
  response: ServerResponse,
  options: BridgeOptions,
): Promise<void> {
  const method = request.method ?? "GET";
  const url = new URL(request.url ?? "/", `http://${options.host}:${options.port}`);

  if (url.pathname === "/health" && method === "GET") {
    const status = await getGhuntStatus(options.profileName);
    sendJson(response, 200, {
      authenticated: status.authenticated,
      binary: status.binary,
      credsPath: status.credsPath,
      installed: status.installed,
      profileHome: status.profileHome,
      profileName: status.profileName,
      service: "ghunt-bridge",
    });
    return;
  }

  if (method === "OPTIONS") {
    sendCorsPreflight(response);
    return;
  }

  if (url.pathname !== "/google-profile" || method !== "POST") {
    sendJson(response, 404, { error: "Not found." });
    return;
  }

  const authHeader = request.headers.authorization?.trim() ?? "";
  if (authHeader !== `Bearer ${options.token}`) {
    sendJson(response, 401, {
      error: "Unauthorized.",
    });
    return;
  }

  const body = await readJsonBody(request, 16_384);
  const email = typeof body.email === "string" ? body.email.trim() : "";
  if (!looksLikeEmail(email)) {
    sendJson(response, 400, { error: "email is required." });
    return;
  }

  let lookup: GhuntLookupResult;
  try {
    lookup = await runGhuntEmailLookup(email, {
      profileName: options.profileName,
      timeoutMs: GHUNT_TIMEOUT_MS,
    });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "GHunt lookup failed.";
    const normalizedMessage = message.toLowerCase();
    const statusCode = normalizedMessage.includes("generate a new session") ||
      normalizedMessage.includes("no stored session found") ||
      normalizedMessage.includes("stored session is corrupted")
      ? 503
      : normalizedMessage.includes("timed out") ||
          normalizedMessage.includes("exit code 124")
        ? 504
        : 502;
    sendJson(response, statusCode, {
      error: message,
      source: "ghunt-local",
      status: "error",
    });
    return;
  }

  if (lookup.profile) {
    sendJson(response, 200, {
      checkedAt: lookup.checkedAt,
      profile: lookup.profile,
      source: "ghunt-local",
      status: lookup.status,
      warnings: lookup.warnings,
    });
    return;
  }

  sendJson(response, 200, {
    checkedAt: lookup.checkedAt,
    profile: null,
    source: "ghunt-local",
    status: lookup.status,
    warnings: lookup.warnings.length > 0
      ? lookup.warnings
      : ["GHunt did not find a public Google profile."],
  });
}

function parseStatusArgs(argv: string[]): { jsonPath: string | null; profileName: string } {
  let profileName = DEFAULT_PROFILE_NAME;
  let jsonPath: string | null = null;

  for (let index = 0; index < argv.length; index += 1) {
    const value = argv[index];
    if (value === "--profile") {
      profileName = requireValue(argv, ++index, "--profile");
      continue;
    }
    if (value === "--json") {
      jsonPath = requireValue(argv, ++index, "--json");
      continue;
    }
    throw new Error(`Unknown status option: ${value}`);
  }

  return { jsonPath, profileName: validateProfileName(profileName) };
}

function requireValue(argv: string[], index: number, flag: string): string {
  const value = argv[index];
  if (value === undefined || value.length === 0) {
    throw new Error(`Missing value after ${flag}.`);
  }
  return value;
}

function parseLoginArgs(argv: string[]): { clean: boolean; profileName: string } {
  let clean = false;
  let profileName = DEFAULT_PROFILE_NAME;

  for (let index = 0; index < argv.length; index += 1) {
    const value = argv[index];
    if (value === "--clean") {
      clean = true;
      continue;
    }
    if (value === "--profile") {
      profileName = requireValue(argv, ++index, "--profile");
      continue;
    }
    throw new Error(`Unknown login option: ${value}`);
  }

  return { clean, profileName: validateProfileName(profileName) };
}

function parseBridgeArgs(argv: string[]): BridgeOptions {
  let host = DEFAULT_BRIDGE_HOST;
  let port = DEFAULT_BRIDGE_PORT;
  let profileName = DEFAULT_PROFILE_NAME;
  let token = process.env.BACKEND_AUTH_TOKEN?.trim() ?? "";

  for (let index = 0; index < argv.length; index += 1) {
    const value = argv[index];
    if (value === "--host") {
      host = requireValue(argv, ++index, "--host");
      continue;
    }
    if (value === "--port") {
      port = Number(requireValue(argv, ++index, "--port"));
      if (!Number.isInteger(port) || port <= 0 || port > 65535) {
        throw new Error("--port must be an integer between 1 and 65535.");
      }
      continue;
    }
    if (value === "--profile") {
      profileName = requireValue(argv, ++index, "--profile");
      continue;
    }
    if (value === "--token") {
      token = requireValue(argv, ++index, "--token");
      continue;
    }
    throw new Error(`Unknown bridge option: ${value}`);
  }

  if (!token) {
    throw new Error(
      "Set BACKEND_AUTH_TOKEN or pass --token before starting the GHunt bridge.",
    );
  }

  return {
    host,
    port,
    profileName: validateProfileName(profileName),
    token,
  };
}

function parseModuleArgs(
  moduleName: "email" | "gaia" | "drive" | "geolocate" | "spiderdal",
  argv: string[],
): {
  jsonPath: string | null;
  passThrough: string[];
  positionals: string[];
  profileName: string;
  timeoutMs?: number;
} {
  const positionals: string[] = [];
  const passThrough: string[] = [];
  let jsonPath: string | null = null;
  let profileName = DEFAULT_PROFILE_NAME;

  for (let index = 0; index < argv.length; index += 1) {
    const value = argv[index];
    if (value === "--profile") {
      profileName = requireValue(argv, ++index, "--profile");
      continue;
    }
    if (value === "--json") {
      jsonPath = requireValue(argv, ++index, "--json");
      continue;
    }
    if (moduleName === "geolocate" || moduleName === "spiderdal") {
      passThrough.push(value);
      if (value === "--bssid" || value === "-b" || value === "--file" || value === "-f" || value === "--package" || value === "-p" || value === "--fingerprint" || value === "-u" || value === "--url" || value === "-s") {
        const next = argv[index + 1];
        if (next === undefined) {
          throw new Error(`Missing value after ${value}.`);
        }
        passThrough.push(next);
        index += 1;
      }
      continue;
    }
    positionals.push(value);
  }

  return {
    jsonPath,
    passThrough,
    positionals,
    profileName: validateProfileName(profileName),
  };
}

async function assertGhuntInstalled(): Promise<void> {
  const binary = resolveVenvGhunt();
  if (await fileExists(binary)) {
    return;
  }
  throw new Error(
    `GHunt is not installed. Run "npm run ghunt:setup" first. Expected binary: ${binary}`,
  );
}

async function ensureProfileHome(profileName: string): Promise<void> {
  const home = resolveProfileHome(profileName);
  await ensureDirectory(home, 0o700);
  await ensureDirectory(join(home, ".malfrats"), 0o700);
  await ensureDirectory(join(home, ".malfrats", "ghunt"), 0o700);
  await ensureDirectory(join(home, ".config"), 0o700);
  await ensureDirectory(join(home, ".cache"), 0o700);
}

async function ensureDirectory(path: string, mode = 0o755): Promise<void> {
  await mkdir(path, { mode, recursive: true });
  try {
    await chmod(path, mode);
  } catch {
    // Directory permissions are best-effort on filesystems that do not support chmod.
  }
}

async function runModuleWithTempJson(
  args: string[],
  profileName: string,
): Promise<void> {
  const tempDir = await mkdtemp(join(tmpdir(), "senderstack-ghunt-json-"));
  const outputPath = join(tempDir, "output.json");

  try {
    await runGhuntCommand([...args, "--json", outputPath], {
      env: buildGhuntEnv(profileName),
    });
    const raw = await readFile(outputPath, "utf8");
    process.stdout.write(raw.endsWith("\n") ? raw : `${raw}\n`);
  } finally {
    await rm(tempDir, { force: true, recursive: true });
  }
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await access(path, fsConstants.F_OK);
    return true;
  } catch {
    return false;
  }
}

function tryFindPythonCandidate(): PythonCandidate | null {
  const candidates: PythonCandidate[] = [];
  if (process.env.GHUNT_PYTHON?.trim()) {
    candidates.push({ args: [], command: process.env.GHUNT_PYTHON.trim() });
  }
  candidates.push({ args: [], command: "python3" });
  candidates.push({ args: [], command: "python" });
  if (process.platform === "win32") {
    candidates.push({ args: ["-3"], command: "py" });
  }

  for (const candidate of candidates) {
    const verdict = checkPythonCandidate(candidate);
    if (verdict) {
      return verdict;
    }
  }

  return null;
}

function findUvCandidate(): PythonCandidate | null {
  const candidates: PythonCandidate[] = [];
  if (process.env.GHUNT_UV?.trim()) {
    candidates.push({ args: [], command: process.env.GHUNT_UV.trim() });
  }
  candidates.push({ args: [], command: "uv" });

  for (const candidate of candidates) {
    const probe = spawnSync(candidate.command, ["--version"], {
      encoding: "utf8",
      env: process.env,
    });
    if (probe.status === 0) {
      return candidate;
    }
  }

  return null;
}

function checkPythonCandidate(candidate: PythonCandidate): PythonCandidate | null {
  const probe = spawnSync(
    candidate.command,
    [...candidate.args, "-c", "import sys; print('.'.join(map(str, sys.version_info[:3])))"],
    {
      encoding: "utf8",
      env: process.env,
    },
  );
  if (probe.status !== 0 || !probe.stdout) {
    return null;
  }
  const version = probe.stdout.trim().split(/\s+/)[0] ?? "";
  const [major, minor] = version
    .split(".")
    .slice(0, 2)
    .map((part) => Number(part));
  if (major > 3 || (major === 3 && minor >= 10)) {
    return candidate;
  }
  return null;
}

function probePythonVersion(executable: string): PythonVersion | null {
  const probe = spawnSync(
    executable,
    ["-c", "import sys; print('.'.join(map(str, sys.version_info[:3])))"],
    {
      encoding: "utf8",
      env: process.env,
    },
  );
  if (probe.status !== 0 || !probe.stdout) {
    return null;
  }

  const version = probe.stdout.trim().split(/\s+/)[0] ?? "";
  const [major, minor, patch] = version
    .split(".")
    .slice(0, 3)
    .map((part) => Number(part));
  if ([major, minor, patch].some((value) => Number.isNaN(value))) {
    return null;
  }

  return { major, minor, patch };
}

function isPythonVersionAtLeast(
  version: PythonVersion,
  major: number,
  minor: number,
): boolean {
  if (version.major > major) {
    return true;
  }
  if (version.major < major) {
    return false;
  }
  return version.minor >= minor;
}

function emailDomain(email: string): string {
  return email.split("@")[1]?.toLowerCase() ?? "";
}

function calendarExposureFrom(
  details: JsonShape | null,
  eventItems: unknown[],
): CalendarExposureLevel {
  if (!details && eventItems.length === 0) {
    return "none";
  }
  return eventItems.length > 0 ? "full-events" : "metadata";
}

function findProfileContainer(root: JsonShape): JsonShape | null {
  for (const value of Object.values(root)) {
    const record = asRecord(value);
    if (record && "profile" in record) {
      return record;
    }
  }
  return null;
}

function sumMapStats(stats: JsonShape | null): number | null {
  if (!stats) {
    return null;
  }
  const keys = ["Reviews", "Ratings", "Photos"] as const;
  let total = 0;
  let matched = false;
  for (const key of keys) {
    const value = stats[key];
    if (typeof value === "number" && Number.isFinite(value)) {
      total += value;
      matched = true;
    }
  }
  return matched ? total : 0;
}

function uniqueStrings(values: unknown[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    if (typeof value !== "string") continue;
    const trimmed = value.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
  }
  return result;
}

function asRecord(value: unknown): JsonShape | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  return value as JsonShape;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function readString(value: JsonShape | null, key: string): string | null {
  if (!value) return null;
  const selected = value[key];
  return typeof selected === "string" && selected.trim().length > 0
    ? selected
    : null;
}

function readBoolean(value: JsonShape | null, key: string): boolean {
  if (!value) return false;
  return value[key] === true;
}

function looksLikeEmail(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function extractGhuntWarnings(stdout: string, stderr: string): string[] {
  const messages = [stdout, stderr]
    .flatMap((chunk) => chunk.split("\n"))
    .map((line) => line.trim())
    .filter(Boolean);
  const warnings = messages.filter((line) =>
    /target wasn't found|given information does not match a public google account|no stored session found|stored session is corrupted/i.test(
      line,
    ),
  );
  return uniqueStrings(warnings);
}

function formatProcessFailure(result: GhuntRunResult): string {
  const chunks = [result.stdout.trim(), result.stderr.trim()].filter(Boolean);
  return chunks.join("\n");
}

async function spawnProcess(
  command: string,
  args: string[],
  options: {
    capture: boolean;
    env: NodeJS.ProcessEnv;
    timeoutMs?: number;
  },
): Promise<GhuntRunResult> {
  return new Promise<GhuntRunResult>((resolve, reject) => {
    const spawnOptions: SpawnOptions = {
      env: options.env,
      stdio: options.capture ? ["ignore", "pipe", "pipe"] : "inherit",
    };
    const child = spawn(command, args, spawnOptions);
    let stdout = "";
    let stderr = "";
    let completed = false;
    const timeoutId =
      options.timeoutMs && options.timeoutMs > 0
        ? setTimeout(() => {
            if (completed) return;
            completed = true;
            child.kill("SIGKILL");
            resolve({
              code: 124,
              stderr,
              stdout,
              timedOut: true,
            });
          }, options.timeoutMs)
        : null;

    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", (error) => {
      if (timeoutId) clearTimeout(timeoutId);
      if (completed) return;
      completed = true;
      reject(error);
    });
    child.on("close", (code) => {
      if (timeoutId) clearTimeout(timeoutId);
      if (completed) return;
      completed = true;
      resolve({
        code: code ?? 0,
        stderr,
        stdout,
        timedOut: false,
      });
    });
  });
}

async function runProcess(
  command: string,
  args: string[],
  options: {
    env: NodeJS.ProcessEnv;
    stdio?: "inherit";
    timeoutMs?: number;
  },
): Promise<void> {
  const result = await spawnProcess(command, args, {
    capture: false,
    env: options.env,
    timeoutMs: options.timeoutMs,
  });

  if (result.timedOut) {
    throw new Error(
      `Command timed out after ${options.timeoutMs ?? 0}ms: ${command} ${args.join(" ")}`,
    );
  }

  if (result.code !== 0) {
    throw new Error(
      `Command failed with exit code ${result.code}: ${command} ${args.join(" ")}`,
    );
  }
}

async function readJsonBody(
  request: IncomingMessage,
  maxBytes: number,
): Promise<JsonShape> {
  const chunks: Buffer[] = [];
  let size = 0;

  return new Promise<JsonShape>((resolve, reject) => {
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("Request body is too large."));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text.length > 0 ? (JSON.parse(text) as JsonShape) : {});
      } catch (error) {
        reject(error);
      }
    });
    request.on("error", (error) => {
      reject(error);
    });
  });
}

function sendJson(
  response: ServerResponse,
  statusCode: number,
  payload: unknown,
): void {
  const body = JSON.stringify(payload, null, 2);
  response.statusCode = statusCode;
  response.setHeader("content-type", "application/json; charset=utf-8");
  response.setHeader("cache-control", "no-store");
  response.setHeader("access-control-allow-origin", "*");
  response.setHeader("access-control-allow-headers", "authorization, content-type");
  response.setHeader("access-control-allow-methods", "GET, POST, OPTIONS");
  response.setHeader("access-control-allow-private-network", "true");
  response.end(body);
}

function sendCorsPreflight(response: ServerResponse): void {
  response.statusCode = 204;
  response.setHeader("access-control-allow-origin", "*");
  response.setHeader("access-control-allow-headers", "authorization, content-type");
  response.setHeader("access-control-allow-methods", "GET, POST, OPTIONS");
  response.setHeader("access-control-allow-private-network", "true");
  response.setHeader("cache-control", "no-store");
  response.end();
}

async function writeJsonOutput(path: string, value: unknown): Promise<void> {
  const resolved = resolve(path);
  await mkdir(dirname(resolved), { recursive: true });
  await writeFile(resolved, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}
