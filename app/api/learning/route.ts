import {
  listLearningCandidates,
  reviewLearningCandidate,
} from "@/lib/learning";
import {
  TECHNOLOGY_CATEGORIES,
  type TechnologyCategory,
} from "@/lib/recon/types";
import {
  requireLearningAdmin,
  webAccessError,
} from "@/lib/auth/web";
import { AuthenticationError } from "@/lib/auth/session";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 4_096;

export async function GET(request: Request): Promise<Response> {
  try {
    await requireLearningAdmin(request);
    const requested = Number(
      new URL(request.url).searchParams.get("limit") ?? "100",
    );
    const candidates = await listLearningCandidates(
      Number.isFinite(requested) ? requested : 100,
    );
    return Response.json(
      { candidates },
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    if (error instanceof AuthenticationError) {
      return webAccessError(error);
    }
    console.error(
      JSON.stringify({
        event: "learning_queue_read_failed",
        message: errorMessage(error),
      }),
    );
    return Response.json(
      { error: "The learning queue is temporarily unavailable." },
      { status: 500 },
    );
  }
}

export async function POST(request: Request): Promise<Response> {
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > MAX_BODY_BYTES) {
    return Response.json({ error: "Request body is too large." }, { status: 413 });
  }
  try {
    await requireLearningAdmin(request, { mutation: true });
    const body = await request.text();
    if (body.length > MAX_BODY_BYTES) {
      return Response.json(
        { error: "Request body is too large." },
        { status: 413 },
      );
    }
    const payload = JSON.parse(body) as {
      action?: unknown;
      category?: unknown;
      description?: unknown;
      fingerprintId?: unknown;
      homepage?: unknown;
      providerId?: unknown;
      providerName?: unknown;
    };
    if (
      payload.action !== "approve" &&
      payload.action !== "dismiss"
    ) {
      return Response.json(
        { error: "action must be approve or dismiss." },
        { status: 400 },
      );
    }
    if (typeof payload.fingerprintId !== "string") {
      return Response.json(
        { error: "fingerprintId is required." },
        { status: 400 },
      );
    }
    const category =
      typeof payload.category === "string" &&
      TECHNOLOGY_CATEGORIES.includes(payload.category as TechnologyCategory)
        ? (payload.category as TechnologyCategory)
        : undefined;
    const candidate = await reviewLearningCandidate({
      action: payload.action,
      category,
      description:
        typeof payload.description === "string"
          ? payload.description
          : undefined,
      fingerprintId: payload.fingerprintId,
      homepage:
        payload.homepage === null || typeof payload.homepage === "string"
          ? payload.homepage
          : undefined,
      providerId:
        typeof payload.providerId === "string"
          ? payload.providerId
          : undefined,
      providerName:
        typeof payload.providerName === "string"
          ? payload.providerName
          : undefined,
    });
    return Response.json(
      { candidate },
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    if (error instanceof AuthenticationError) {
      return webAccessError(error);
    }
    const message = errorMessage(error);
    const isInputError =
      error instanceof SyntaxError ||
      /required|invalid|must be|homepage/i.test(message);
    if (!isInputError) {
      console.error(
        JSON.stringify({
          event: "learning_queue_review_failed",
          message,
        }),
      );
    }
    return Response.json(
      { error: isInputError ? message : "The learning review could not be saved." },
      { status: isInputError ? 400 : 500 },
    );
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown error";
}
