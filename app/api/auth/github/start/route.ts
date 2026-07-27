import { createGitHubAuthorization } from "@/lib/auth/github";
import { MissingRuntimeConfigurationError } from "@/lib/auth/runtime";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  try {
    const redirectTo =
      new URL(request.url).searchParams.get("redirectTo") ?? "/account";
    const authorization = await createGitHubAuthorization(
      request,
      redirectTo,
    );
    return new Response(null, {
      headers: {
        "cache-control": "no-store",
        location: authorization.url,
        "set-cookie": authorization.cookie,
      },
      status: 302,
    });
  } catch (error) {
    if (error instanceof MissingRuntimeConfigurationError) {
      return Response.redirect(
        new URL("/account?error=github-not-configured", request.url),
        302,
      );
    }
    console.error(
      JSON.stringify({
        event: "github_oauth_start_failed",
        message: error instanceof Error ? error.message : "Unknown error",
      }),
    );
    return Response.redirect(
      new URL("/account?error=github-start-failed", request.url),
      302,
    );
  }
}
