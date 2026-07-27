import { ensureSchema, getD1 } from "@/db";
import { pkceChallenge, randomToken, sha256, timingSafeEqualText } from "./crypto";
import { requiredRuntimeValue } from "./runtime";
import {
  cookieValue,
  createUserSession,
  serializeCookie,
  sessionCookie,
  type SessionUser,
} from "./session";

const OAUTH_STATE_COOKIE = "senderstack_oauth_state";
const OAUTH_ATTEMPT_TTL_MS = 10 * 60 * 1_000;
const GITHUB_API_VERSION = "2022-11-28";

type OAuthAttemptRow = {
  code_verifier: string;
  expires_at: number;
  redirect_to: string;
};

type GitHubTokenPayload = {
  access_token?: unknown;
  error?: unknown;
  error_description?: unknown;
};

type GitHubProfilePayload = {
  avatar_url?: unknown;
  email?: unknown;
  id?: unknown;
  login?: unknown;
  name?: unknown;
};

type GitHubEmailPayload = {
  email?: unknown;
  primary?: unknown;
  verified?: unknown;
  visibility?: unknown;
};

export type GitHubAuthorization = {
  cookie: string;
  url: string;
};

export type GitHubLoginResult = {
  clearOAuthCookie: string;
  redirectTo: string;
  sessionCookie: string;
  user: SessionUser;
};

export async function createGitHubAuthorization(
  request: Request,
  redirectTo: string,
): Promise<GitHubAuthorization> {
  await ensureSchema();
  const clientId = requiredRuntimeValue("GITHUB_CLIENT_ID");
  const state = randomToken(32);
  const verifier = randomToken(64);
  const now = Date.now();
  const stateHash = await sha256(state);
  const d1 = getD1();
  await d1.batch([
    d1
      .prepare("DELETE FROM oauth_login_attempts WHERE expires_at <= ?1")
      .bind(now),
    d1
      .prepare(
        `
          INSERT INTO oauth_login_attempts (
            state_hash, code_verifier, redirect_to, created_at, expires_at
          )
          VALUES (?1, ?2, ?3, ?4, ?5)
        `,
      )
      .bind(
        stateHash,
        verifier,
        safeRedirectPath(redirectTo),
        now,
        now + OAUTH_ATTEMPT_TTL_MS,
      ),
  ]);

  const callbackUrl = new URL("/api/auth/github/callback", request.url);
  const authorizationUrl = new URL("https://github.com/login/oauth/authorize");
  authorizationUrl.searchParams.set("client_id", clientId);
  authorizationUrl.searchParams.set("redirect_uri", callbackUrl.toString());
  authorizationUrl.searchParams.set("scope", "read:user user:email");
  authorizationUrl.searchParams.set("state", state);
  authorizationUrl.searchParams.set(
    "code_challenge",
    await pkceChallenge(verifier),
  );
  authorizationUrl.searchParams.set("code_challenge_method", "S256");
  authorizationUrl.searchParams.set("allow_signup", "true");

  return {
    cookie: serializeCookie(OAUTH_STATE_COOKIE, state, request, {
      maxAge: Math.floor(OAUTH_ATTEMPT_TTL_MS / 1_000),
      path: "/api/auth/github",
    }),
    url: authorizationUrl.toString(),
  };
}

export async function completeGitHubAuthorization(
  request: Request,
  code: string,
  state: string,
  fetcher: typeof fetch = fetch,
): Promise<GitHubLoginResult> {
  const cookieState = cookieValue(
    request.headers.get("cookie"),
    OAUTH_STATE_COOKIE,
  );
  if (
    !cookieState ||
    !(await timingSafeEqualText(cookieState, state))
  ) {
    throw new Error("The GitHub sign-in state could not be verified.");
  }

  await ensureSchema();
  const stateHash = await sha256(state);
  const d1 = getD1();
  const attempt = await d1
    .prepare(
      `
        SELECT code_verifier, redirect_to, expires_at
        FROM oauth_login_attempts
        WHERE state_hash = ?1
      `,
    )
    .bind(stateHash)
    .first<OAuthAttemptRow>();
  if (!attempt || attempt.expires_at <= Date.now()) {
    throw new Error("This GitHub sign-in attempt expired. Please try again.");
  }

  await d1
    .prepare("DELETE FROM oauth_login_attempts WHERE state_hash = ?1")
    .bind(stateHash)
    .run();

  const accessToken = await exchangeCode(
    request,
    code,
    attempt.code_verifier,
    fetcher,
  );
  const profile = await fetchGitHubProfile(accessToken, fetcher);
  const email =
    profile.email ??
    (await fetchPrimaryEmail(accessToken, fetcher));
  const now = Date.now();
  const existing = await d1
    .prepare("SELECT id FROM users WHERE github_user_id = ?1")
    .bind(profile.id)
    .first<{ id: string }>();
  const userId = existing?.id ?? crypto.randomUUID();
  await d1
    .prepare(
      `
        INSERT INTO users (
          id, github_user_id, github_login, email, name, avatar_url,
          status, created_at, updated_at, last_login_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7, ?7)
        ON CONFLICT(github_user_id) DO UPDATE SET
          github_login = excluded.github_login,
          email = excluded.email,
          name = excluded.name,
          avatar_url = excluded.avatar_url,
          updated_at = excluded.updated_at,
          last_login_at = excluded.last_login_at
      `,
    )
    .bind(
      userId,
      profile.id,
      profile.login,
      email,
      profile.name,
      profile.avatarUrl,
      now,
    )
    .run();

  const sessionToken = await createUserSession(userId, request);
  return {
    clearOAuthCookie: serializeCookie(OAUTH_STATE_COOKIE, "", request, {
      maxAge: 0,
      path: "/api/auth/github",
    }),
    redirectTo: attempt.redirect_to,
    sessionCookie: sessionCookie(sessionToken, request),
    user: {
      avatarUrl: profile.avatarUrl,
      email,
      githubLogin: profile.login,
      id: userId,
      name: profile.name,
    },
  };
}

async function exchangeCode(
  request: Request,
  code: string,
  verifier: string,
  fetcher: typeof fetch,
): Promise<string> {
  const response = await fetcher("https://github.com/login/oauth/access_token", {
    body: new URLSearchParams({
      client_id: requiredRuntimeValue("GITHUB_CLIENT_ID"),
      client_secret: requiredRuntimeValue("GITHUB_CLIENT_SECRET"),
      code,
      code_verifier: verifier,
      redirect_uri: new URL("/api/auth/github/callback", request.url).toString(),
    }),
    headers: {
      accept: "application/json",
      "content-type": "application/x-www-form-urlencoded",
    },
    method: "POST",
  });
  const payload = (await response.json()) as GitHubTokenPayload;
  const accessToken =
    typeof payload.access_token === "string" ? payload.access_token : null;
  if (!response.ok || !accessToken) {
    const description =
      typeof payload.error_description === "string"
        ? payload.error_description
        : "GitHub did not return an access token.";
    throw new Error(description);
  }
  return accessToken;
}

async function fetchGitHubProfile(
  accessToken: string,
  fetcher: typeof fetch,
): Promise<{
  avatarUrl: string | null;
  email: string | null;
  id: string;
  login: string;
  name: string | null;
}> {
  const response = await fetcher("https://api.github.com/user", {
    headers: githubHeaders(accessToken),
  });
  const payload = (await response.json()) as GitHubProfilePayload;
  const id =
    typeof payload.id === "number" || typeof payload.id === "string"
      ? String(payload.id)
      : null;
  const login = typeof payload.login === "string" ? payload.login : null;
  if (!response.ok || !id || !login) {
    throw new Error("GitHub did not return a valid user profile.");
  }
  return {
    avatarUrl:
      typeof payload.avatar_url === "string" ? payload.avatar_url : null,
    email: typeof payload.email === "string" ? payload.email : null,
    id,
    login,
    name: typeof payload.name === "string" ? payload.name : null,
  };
}

async function fetchPrimaryEmail(
  accessToken: string,
  fetcher: typeof fetch,
): Promise<string | null> {
  const response = await fetcher("https://api.github.com/user/emails", {
    headers: githubHeaders(accessToken),
  });
  if (!response.ok) return null;
  const payload = (await response.json()) as GitHubEmailPayload[];
  const preferred = payload.find(
    (email) =>
      email.primary === true &&
      email.verified === true &&
      typeof email.email === "string",
  );
  return typeof preferred?.email === "string" ? preferred.email : null;
}

function githubHeaders(accessToken: string): HeadersInit {
  return {
    accept: "application/vnd.github+json",
    authorization: `Bearer ${accessToken}`,
    "user-agent": "SenderStack",
    "x-github-api-version": GITHUB_API_VERSION,
  };
}

function safeRedirectPath(value: string): string {
  const trimmed = value.trim();
  return trimmed.startsWith("/") && !trimmed.startsWith("//")
    ? trimmed.slice(0, 500)
    : "/account";
}
