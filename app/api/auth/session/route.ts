import {
  AuthenticationError,
  clearSessionCookie,
  getSessionUser,
  requireSameOrigin,
  revokeCurrentSession,
} from "@/lib/auth/session";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  const user = await getSessionUser(request);
  return Response.json(
    { authenticated: Boolean(user), user },
    { headers: { "cache-control": "no-store" } },
  );
}

export async function DELETE(request: Request): Promise<Response> {
  try {
    requireSameOrigin(request);
    await revokeCurrentSession(request);
    return Response.json(
      { authenticated: false, user: null },
      {
        headers: {
          "cache-control": "no-store",
          "set-cookie": clearSessionCookie(request),
        },
      },
    );
  } catch (error) {
    const status =
      error instanceof AuthenticationError ? error.status : 500;
    return Response.json(
      {
        error:
          error instanceof AuthenticationError
            ? error.message
            : "Sign out could not be completed.",
      },
      { status },
    );
  }
}
