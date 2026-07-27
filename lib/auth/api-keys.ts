import { ensureSchema, getD1 } from "@/db";
import {
  randomToken,
  sha256,
  timingSafeEqualText,
} from "./crypto";
import { AuthenticationError } from "./session";
import { parseApiKeyId } from "./api-key-format";

export const API_SCOPES = [
  "history:read",
  "scans:read",
  "scans:write",
] as const;

export type ApiScope = (typeof API_SCOPES)[number];

const MAX_ACTIVE_KEYS = 10;
const DAILY_REQUEST_LIMIT = 5_000;
const DAILY_SCAN_LIMIT = 50;
const MINUTE_REQUEST_LIMIT = 120;
const MINUTE_SCAN_LIMIT = 10;

type ApiKeyRow = {
  created_at: number;
  expires_at: number | null;
  id: string;
  key_prefix: string;
  last_used_at: number | null;
  name: string;
  revoked_at: number | null;
  scopes_json: string;
  secret_hash: string;
  user_id: string;
};

export type ApiKeySummary = {
  createdAt: string;
  expiresAt: string | null;
  id: string;
  keyPrefix: string;
  lastUsedAt: string | null;
  name: string;
  revokedAt: string | null;
  scopes: ApiScope[];
};

export type ApiPrincipal = {
  apiKeyId: string;
  scopes: ApiScope[];
  userId: string;
};

export class ApiLimitError extends Error {
  readonly retryAfterSeconds: number;

  constructor(message: string, retryAfterSeconds: number) {
    super(message);
    this.name = "ApiLimitError";
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export async function listApiKeys(
  userId: string,
): Promise<ApiKeySummary[]> {
  await ensureSchema();
  const rows = await getD1()
    .prepare(
      `
        SELECT
          id, user_id, name, key_prefix, secret_hash, scopes_json,
          created_at, expires_at, last_used_at, revoked_at
        FROM api_keys
        WHERE user_id = ?1
        ORDER BY created_at DESC
        LIMIT 100
      `,
    )
    .bind(userId)
    .all<ApiKeyRow>();
  return rows.results.map(toSummary);
}

export async function createApiKey(
  userId: string,
  name: string,
  expiresInDays: number | null,
): Promise<{ apiKey: ApiKeySummary; secret: string }> {
  await ensureSchema();
  const normalizedName = validateKeyName(name);
  const d1 = getD1();
  const active = await d1
    .prepare(
      `
        SELECT COUNT(*) AS count
        FROM api_keys
        WHERE
          user_id = ?1
          AND revoked_at IS NULL
          AND (expires_at IS NULL OR expires_at > ?2)
      `,
    )
    .bind(userId, Date.now())
    .first<{ count: number }>();
  if ((active?.count ?? 0) >= MAX_ACTIVE_KEYS) {
    throw new AuthenticationError(
      `Each account can have at most ${MAX_ACTIVE_KEYS} active API keys.`,
      409,
    );
  }

  const id = randomToken(9);
  const keyPrefix = `ssk_live_${id}`;
  const secret = `${keyPrefix}_${randomToken(32)}`;
  const now = Date.now();
  const expiresAt =
    expiresInDays === null
      ? null
      : now + validateExpiryDays(expiresInDays) * 24 * 60 * 60 * 1_000;
  const scopes = [...API_SCOPES];
  await d1
    .prepare(
      `
        INSERT INTO api_keys (
          id, user_id, name, key_prefix, secret_hash, scopes_json,
          created_at, expires_at, last_used_at, revoked_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)
      `,
    )
    .bind(
      id,
      userId,
      normalizedName,
      keyPrefix,
      await sha256(secret),
      JSON.stringify(scopes),
      now,
      expiresAt,
    )
    .run();

  return {
    apiKey: {
      createdAt: new Date(now).toISOString(),
      expiresAt: expiresAt === null ? null : new Date(expiresAt).toISOString(),
      id,
      keyPrefix,
      lastUsedAt: null,
      name: normalizedName,
      revokedAt: null,
      scopes,
    },
    secret,
  };
}

export async function revokeApiKey(
  userId: string,
  apiKeyId: string,
): Promise<boolean> {
  await ensureSchema();
  const result = await getD1()
    .prepare(
      `
        UPDATE api_keys
        SET revoked_at = ?1
        WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL
      `,
    )
    .bind(Date.now(), apiKeyId, userId)
    .run();
  return result.meta.changes === 1;
}

export async function authenticateApiKey(
  request: Request,
  requiredScope: ApiScope,
  options: { scanRequest?: boolean } = {},
): Promise<ApiPrincipal> {
  const authorization = request.headers.get("authorization");
  const token =
    authorization?.startsWith("Bearer ")
      ? authorization.slice("Bearer ".length).trim()
      : null;
  const parsedId = token ? parseApiKeyId(token) : null;
  if (!token || !parsedId) {
    throw new AuthenticationError(
      "Provide a SenderStack API key as a Bearer token.",
    );
  }

  await ensureSchema();
  const row = await getD1()
    .prepare(
      `
        SELECT
          id, user_id, name, key_prefix, secret_hash, scopes_json,
          created_at, expires_at, last_used_at, revoked_at
        FROM api_keys
        WHERE id = ?1
        LIMIT 1
      `,
    )
    .bind(parsedId)
    .first<ApiKeyRow>();
  const computedHash = await sha256(token);
  if (
    !row ||
    row.revoked_at !== null ||
    (row.expires_at !== null && row.expires_at <= Date.now()) ||
    !(await timingSafeEqualText(computedHash, row.secret_hash))
  ) {
    throw new AuthenticationError("This SenderStack API key is invalid.");
  }
  const scopes = parseScopes(row.scopes_json);
  if (!scopes.includes(requiredScope)) {
    throw new AuthenticationError(
      `This API key does not have the ${requiredScope} scope.`,
      403,
    );
  }

  await enforceApiLimits(row.id, Boolean(options.scanRequest));
  await getD1()
    .prepare("UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2")
    .bind(Date.now(), row.id)
    .run();
  return { apiKeyId: row.id, scopes, userId: row.user_id };
}

async function enforceApiLimits(
  apiKeyIdValue: string,
  isScan: boolean,
): Promise<void> {
  const now = Date.now();
  const usageDate = new Date(now).toISOString().slice(0, 10);
  const scanIncrement = isScan ? 1 : 0;
  const daily = await getD1()
    .prepare(
      `
        INSERT INTO api_usage_daily (
          api_key_id, usage_date, request_count, scan_count, last_request_at
        )
        VALUES (?1, ?2, 1, ?3, ?4)
        ON CONFLICT(api_key_id, usage_date) DO UPDATE SET
          request_count = request_count + 1,
          scan_count = scan_count + ?3,
          last_request_at = ?4
        WHERE
          request_count < ?5
          AND scan_count + ?3 <= ?6
      `,
    )
    .bind(
      apiKeyIdValue,
      usageDate,
      scanIncrement,
      now,
      DAILY_REQUEST_LIMIT,
      DAILY_SCAN_LIMIT,
    )
    .run();
  if (daily.meta.changes !== 1) {
    throw new ApiLimitError(
      "This API key reached its daily SenderStack usage limit.",
      secondsUntilTomorrow(now),
    );
  }

  const windowStartedAt = Math.floor(now / 60_000) * 60_000;
  const minute = await getD1()
    .prepare(
      `
        INSERT INTO api_rate_windows (
          api_key_id, window_started_at, request_count, scan_count
        )
        VALUES (?1, ?2, 1, ?3)
        ON CONFLICT(api_key_id, window_started_at) DO UPDATE SET
          request_count = request_count + 1,
          scan_count = scan_count + ?3
        WHERE
          request_count < ?4
          AND scan_count + ?3 <= ?5
      `,
    )
    .bind(
      apiKeyIdValue,
      windowStartedAt,
      scanIncrement,
      MINUTE_REQUEST_LIMIT,
      MINUTE_SCAN_LIMIT,
    )
    .run();
  if (minute.meta.changes !== 1) {
    throw new ApiLimitError(
      "This API key is sending requests too quickly.",
      Math.max(1, Math.ceil((windowStartedAt + 60_000 - now) / 1_000)),
    );
  }
}

function parseScopes(value: string): ApiScope[] {
  try {
    const parsed = JSON.parse(value) as unknown;
    return Array.isArray(parsed)
      ? parsed.filter(
          (scope): scope is ApiScope =>
            typeof scope === "string" &&
            API_SCOPES.some((allowed) => allowed === scope),
        )
      : [];
  } catch {
    return [];
  }
}

function toSummary(row: ApiKeyRow): ApiKeySummary {
  return {
    createdAt: new Date(row.created_at).toISOString(),
    expiresAt:
      row.expires_at === null
        ? null
        : new Date(row.expires_at).toISOString(),
    id: row.id,
    keyPrefix: row.key_prefix,
    lastUsedAt:
      row.last_used_at === null
        ? null
        : new Date(row.last_used_at).toISOString(),
    name: row.name,
    revokedAt:
      row.revoked_at === null
        ? null
        : new Date(row.revoked_at).toISOString(),
    scopes: parseScopes(row.scopes_json),
  };
}

function validateKeyName(value: string): string {
  const normalized = value.trim();
  if (
    normalized.length < 2 ||
    normalized.length > 80 ||
    !/^[\w .:/-]+$/u.test(normalized)
  ) {
    throw new AuthenticationError(
      "API key names must be 2–80 characters using letters, numbers, spaces, and . : / -.",
      400,
    );
  }
  return normalized;
}

function validateExpiryDays(value: number): number {
  if (!Number.isInteger(value) || value < 1 || value > 365) {
    throw new AuthenticationError(
      "API key expiry must be between 1 and 365 days.",
      400,
    );
  }
  return value;
}

function secondsUntilTomorrow(now: number): number {
  const tomorrow = new Date(now);
  tomorrow.setUTCDate(tomorrow.getUTCDate() + 1);
  tomorrow.setUTCHours(0, 0, 0, 0);
  return Math.max(1, Math.ceil((tomorrow.getTime() - now) / 1_000));
}
