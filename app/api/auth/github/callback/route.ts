import { completeGitHubAuthorization } from "@/lib/auth/github";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const providerError = url.searchParams.get("error");
  if (providerError) {
    return Response.redirect(
      new URL(`/account?error=${encodeURIComponent(providerError)}`, request.url),
      302,
    );
  }
  if (!code || !state) {
    return Response.redirect(
      new URL("/account?error=github-callback-invalid", request.url),
      302,
    );
  }

  try {
    const result = await completeGitHubAuthorization(request, code, state);
    const response = new Response(null, {
      headers: {
        "cache-control": "no-store",
        location: result.redirectTo,
      },
      status: 302,
    });
    response.headers.append("set-cookie", result.sessionCookie);
    response.headers.append("set-cookie", result.clearOAuthCookie);
    return response;
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "github_oauth_callback_failed",
        message: error instanceof Error ? error.message : "Unknown error",
      }),
    );
    return Response.redirect(
      new URL("/account?error=github-callback-failed", request.url),
      302,
    );
  }
}
