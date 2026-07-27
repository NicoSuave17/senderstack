import { DomainInputError, normalizeDomainInput } from "@/lib/domain";
import { listInventory, saveResolution } from "@/lib/inventory";
import { resolveSpf } from "@/lib/spf/resolver";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 2_048;

export async function GET(): Promise<Response> {
  try {
    return Response.json(await listInventory(), {
      headers: { "cache-control": "no-store" },
    });
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "inventory_read_failed",
        message: errorMessage(error),
      }),
    );
    return Response.json(
      { error: "The saved domain inventory is temporarily unavailable." },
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
    const bodyText = await request.text();
    if (bodyText.length > MAX_BODY_BYTES) {
      return Response.json({ error: "Request body is too large." }, { status: 413 });
    }

    const payload = JSON.parse(bodyText) as { domain?: unknown };
    if (typeof payload.domain !== "string") {
      return Response.json({ error: "domain is required." }, { status: 400 });
    }

    const domain = normalizeDomainInput(payload.domain);
    const startedAt = Date.now();
    const resolution = await resolveSpf(domain);
    const saved = await saveResolution(resolution, Date.now() - startedAt);

    console.log(
      JSON.stringify({
        domain,
        event: "spf_check_completed",
        lookupCount: resolution.lookupCount,
        providerCount: resolution.providers.length,
        status: resolution.status,
      }),
    );

    return Response.json({ domain: saved, resolution });
  } catch (error) {
    const isInputError =
      error instanceof DomainInputError || error instanceof SyntaxError;
    if (!isInputError) {
      console.error(
        JSON.stringify({
          event: "spf_check_failed",
          message: errorMessage(error),
        }),
      );
    }

    return Response.json(
      {
        error: isInputError
          ? error instanceof DomainInputError
            ? error.message
            : "Send a valid JSON request."
          : "The SPF check could not be completed.",
      },
      { status: isInputError ? 400 : 500 },
    );
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown error";
}
