import { runtimeValue } from "./runtime";
import {
  AuthenticationError,
  getSessionUser,
  requireSameOrigin,
  type SessionUser,
} from "./session";

export type WebAccess = {
  localDevelopment: boolean;
  user: SessionUser | null;
};

export async function requireWebAccess(
  request: Request,
  options: { mutation?: boolean } = {},
): Promise<WebAccess> {
  if (options.mutation) requireSameOrigin(request);
  const user = await getSessionUser(request);
  const localDevelopment = isLocalDevelopmentRequest(request);
  if (!user && !localDevelopment) {
    throw new AuthenticationError("Sign in with GitHub to continue.");
  }
  return { localDevelopment, user };
}

export async function requireLearningAdmin(
  request: Request,
  options: { mutation?: boolean } = {},
): Promise<WebAccess> {
  const access = await requireWebAccess(request, options);
  if (!canReviewLearning(access)) {
    throw new AuthenticationError(
      "This account cannot review catalog learning signals.",
      403,
    );
  }
  return access;
}

export function canReviewLearning(access: WebAccess): boolean {
  if (access.localDevelopment && !access.user) return true;
  return Boolean(
    access.user &&
      adminGitHubLogins().has(access.user.githubLogin.toLowerCase()),
  );
}

export function webAccessError(error: unknown): Response {
  const status = error instanceof AuthenticationError ? error.status : 500;
  if (!(error instanceof AuthenticationError)) {
    console.error(
      JSON.stringify({
        event: "web_access_failed",
        message: error instanceof Error ? error.message : "Unknown error",
      }),
    );
  }
  return Response.json(
    {
      error:
        error instanceof AuthenticationError
          ? error.message
          : "SenderStack could not verify this account.",
      signInUrl: status === 401 ? "/account" : undefined,
    },
    {
      headers: { "cache-control": "no-store" },
      status,
    },
  );
}

export function isLocalDevelopmentRequest(request: Request): boolean {
  const hostname = new URL(request.url).hostname.toLowerCase();
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}

function adminGitHubLogins(): Set<string> {
  return new Set(
    (runtimeValue("ADMIN_GITHUB_LOGINS") ?? "")
      .split(",")
      .map((login) => login.trim().toLowerCase())
      .filter(Boolean),
  );
}
