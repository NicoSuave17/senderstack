import { requireWebAccess, webAccessError } from "@/lib/auth/web";
import {
  getGhuntEmailLookup,
  listGhuntEmailHistory,
  saveGhuntEmailLookup,
} from "@/lib/ghunt/store";
import {
  GhuntEmailInputError,
  normalizeGhuntEmailInput,
} from "@/lib/ghunt/result";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 65_536;

export async function GET(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request);
    const url = new URL(request.url);
    if (url.searchParams.get("history") === "1") {
      return Response.json(
        {
          history: await listGhuntEmailHistory(access.user?.id ?? null, {
            includeUnowned: access.localDevelopment,
            limit: 30,
          }),
        },
        { headers: { "cache-control": "no-store" } },
      );
    }

    const lookupId = url.searchParams.get("lookupId");
    if (!lookupId) {
      return Response.json(
        { error: "lookupId is required." },
        { status: 400 },
      );
    }
    const result = await getGhuntEmailLookup(
      lookupId,
      access.user?.id ?? null,
      access.localDevelopment,
    );
    if (!result) {
      return Response.json(
        { error: "This GHunt email result does not exist." },
        { status: 404 },
      );
    }
    return Response.json(
      { lookupId, result },
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    if (error instanceof Error && error.name === "AuthenticationError") {
      return webAccessError(error);
    }
    console.error(
      JSON.stringify({
        event: "ghunt_email_get_failed",
        message: errorMessage(error),
      }),
    );
    return Response.json(
      { error: "Saved GHunt results are temporarily unavailable." },
      { status: 500 },
    );
  }
}

export async function POST(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request, { mutation: true });
    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (declaredLength > MAX_BODY_BYTES) {
      return Response.json({ error: "Request body is too large." }, { status: 413 });
    }

    const bodyText = await request.text();
    if (bodyText.length > MAX_BODY_BYTES) {
      return Response.json({ error: "Request body is too large." }, { status: 413 });
    }
    const payload = JSON.parse(bodyText) as {
      email?: unknown;
      lookup?: unknown;
    };
    if (typeof payload.email !== "string" || payload.lookup === undefined) {
      return Response.json(
        { error: "email and lookup are required." },
        { status: 400 },
      );
    }

    const email = normalizeGhuntEmailInput(payload.email);
    const saved = await saveGhuntEmailLookup(email, payload.lookup, {
      userId: access.user?.id ?? null,
    });
    console.log(
      JSON.stringify({
        email,
        event: "ghunt_email_lookup_saved",
        lookupId: saved.lookupId,
        status: saved.result.status,
      }),
    );
    return Response.json(saved, {
      headers: { "cache-control": "no-store" },
      status: 201,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AuthenticationError") {
      return webAccessError(error);
    }
    const inputError =
      error instanceof GhuntEmailInputError || error instanceof SyntaxError;
    if (!inputError) {
      console.error(
        JSON.stringify({
          event: "ghunt_email_post_failed",
          message: errorMessage(error),
        }),
      );
    }
    return Response.json(
      {
        error: inputError
          ? error instanceof GhuntEmailInputError
            ? error.message
            : "Send a valid JSON request."
          : "The GHunt result could not be saved.",
      },
      { status: inputError ? 400 : 500 },
    );
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown error";
}
