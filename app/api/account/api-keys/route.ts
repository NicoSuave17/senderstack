import {
  createApiKey,
  listApiKeys,
} from "@/lib/auth/api-keys";
import {
  AuthenticationError,
  requireSameOrigin,
  requireSessionUser,
} from "@/lib/auth/session";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 2_048;

export async function GET(request: Request): Promise<Response> {
  try {
    const user = await requireSessionUser(request);
    return Response.json(
      { apiKeys: await listApiKeys(user.id) },
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    return authErrorResponse(error);
  }
}

export async function POST(request: Request): Promise<Response> {
  try {
    requireSameOrigin(request);
    const user = await requireSessionUser(request);
    const bodyText = await request.text();
    if (bodyText.length > MAX_BODY_BYTES) {
      return Response.json(
        { error: "Request body is too large." },
        { status: 413 },
      );
    }
    const payload = JSON.parse(bodyText) as {
      expiresInDays?: unknown;
      name?: unknown;
    };
    if (typeof payload.name !== "string") {
      return Response.json(
        { error: "name is required." },
        { status: 400 },
      );
    }
    const expiresInDays =
      payload.expiresInDays === null || payload.expiresInDays === undefined
        ? null
        : typeof payload.expiresInDays === "number"
          ? payload.expiresInDays
          : Number.NaN;
    const created = await createApiKey(
      user.id,
      payload.name,
      expiresInDays,
    );
    return Response.json(created, {
      headers: { "cache-control": "no-store" },
      status: 201,
    });
  } catch (error) {
    if (error instanceof SyntaxError) {
      return Response.json(
        { error: "Send a valid JSON request." },
        { status: 400 },
      );
    }
    return authErrorResponse(error);
  }
}

function authErrorResponse(error: unknown): Response {
  const status =
    error instanceof AuthenticationError ? error.status : 500;
  if (!(error instanceof AuthenticationError)) {
    console.error(
      JSON.stringify({
        event: "account_api_keys_failed",
        message: error instanceof Error ? error.message : "Unknown error",
      }),
    );
  }
  return Response.json(
    {
      error:
        error instanceof AuthenticationError
          ? error.message
          : "API keys are temporarily unavailable.",
    },
    { status },
  );
}
