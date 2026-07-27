import { ensureSchema, getD1 } from "@/db";
import { randomToken, sha256 } from "./crypto";

const SESSION_COOKIE = "senderstack_session";
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1_000;
const SESSION_TOUCH_INTERVAL_MS = 15 * 60 * 1_000;

type SessionUserRow = {
  avatar_url: string | null;
  email: string | null;
  expires_at: number;
  github_login: string;
  id: string;
  last_seen_at: number;
  name: string | null;
  status: string;
};

export type SessionUser = {
  avatarUrl: string | null;
  email: string | null;
  githubLogin: string;
  id: string;
  name: string | null;
};

export class AuthenticationError extends Error {
  readonly status: number;

  constructor(message: string, status = 401) {
    super(message);
    this.name = "AuthenticationError";
    this.status = status;
  }
}

export async function createUserSession(
  userId: string,
  request: Request,
): Promise<string> {
  await ensureSchema();
  const token = randomToken(32);
  const tokenHash = await sha256(token);
  const now = Date.now();
  const d1 = getD1();
  await d1.batch([
    d1
      .prepare(
        `
          DELETE FROM user_sessions
          WHERE user_id = ?1 AND (expires_at <= ?2 OR revoked_at IS NOT NULL)
        `,
      )
      .bind(userId, now),
    d1
      .prepare(
        `
          INSERT INTO user_sessions (
            token_hash, user_id, created_at, expires_at, last_seen_at,
            revoked_at, user_agent
          )
          VALUES (?1, ?2, ?3, ?4, ?3, NULL, ?5)
        `,
      )
      .bind(
        tokenHash,
        userId,
        now,
        now + SESSION_TTL_MS,
        request.headers.get("user-agent")?.slice(0, 500) ?? null,
      ),
  ]);
  return token;
}

export async function getSessionUser(
  request: Request,
): Promise<SessionUser | null> {
  const token = cookieValue(request.headers.get("cookie"), SESSION_COOKIE);
  if (!token) return null;

  await ensureSchema();
  const tokenHash = await sha256(token);
  const row = await getD1()
    .prepare(
      `
        SELECT
          u.id, u.github_login, u.email, u.name, u.avatar_url, u.status,
          s.expires_at, s.last_seen_at
        FROM user_sessions s
        INNER JOIN users u ON u.id = s.user_id
        WHERE
          s.token_hash = ?1
          AND s.revoked_at IS NULL
          AND s.expires_at > ?2
        LIMIT 1
      `,
    )
    .bind(tokenHash, Date.now())
    .first<SessionUserRow>();
  if (!row || row.status !== "active") return null;

  const now = Date.now();
  if (now - row.last_seen_at >= SESSION_TOUCH_INTERVAL_MS) {
    await getD1()
      .prepare(
        "UPDATE user_sessions SET last_seen_at = ?1 WHERE token_hash = ?2",
      )
      .bind(now, tokenHash)
      .run();
  }
  return {
    avatarUrl: row.avatar_url,
    email: row.email,
    githubLogin: row.github_login,
    id: row.id,
    name: row.name,
  };
}

export async function requireSessionUser(
  request: Request,
): Promise<SessionUser> {
  const user = await getSessionUser(request);
  if (!user) {
    throw new AuthenticationError("Sign in with GitHub to continue.");
  }
  return user;
}

export async function revokeCurrentSession(request: Request): Promise<void> {
  const token = cookieValue(request.headers.get("cookie"), SESSION_COOKIE);
  if (!token) return;
  await ensureSchema();
  await getD1()
    .prepare(
      `
        UPDATE user_sessions
        SET revoked_at = ?1
        WHERE token_hash = ?2 AND revoked_at IS NULL
      `,
    )
    .bind(Date.now(), await sha256(token))
    .run();
}

export function requireSameOrigin(request: Request): void {
  const origin = request.headers.get("origin");
  if (!origin || origin !== new URL(request.url).origin) {
    throw new AuthenticationError(
      "This request did not come from the SenderStack application.",
      403,
    );
  }
}

export function sessionCookie(token: string, request: Request): string {
  return serializeCookie(SESSION_COOKIE, token, request, {
    maxAge: Math.floor(SESSION_TTL_MS / 1_000),
  });
}

export function clearSessionCookie(request: Request): string {
  return serializeCookie(SESSION_COOKIE, "", request, { maxAge: 0 });
}

export function serializeCookie(
  name: string,
  value: string,
  request: Request,
  options: { maxAge: number; path?: string },
): string {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return (
    `${name}=${encodeURIComponent(value)}; Path=${options.path ?? "/"}; ` +
    `HttpOnly; SameSite=Lax; Max-Age=${options.maxAge}${secure}`
  );
}

export function cookieValue(
  cookieHeader: string | null,
  name: string,
): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return null;
    }
  }
  return null;
}
