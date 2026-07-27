import { runEmailReconStageRequest } from "@/app/api/email-recon/route";
import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson } from "@/lib/api/http";
import { getEmailReconScan } from "@/lib/email-recon/session";
import {
  EMAIL_RECON_STAGE_IDS,
  type EmailReconStageId,
} from "@/lib/email-recon/types";

export const dynamic = "force-dynamic";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string; stage: string }> },
): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:write");
    const { id, stage: rawStage } = await context.params;
    const stage = emailStage(rawStage);
    if (!stage) {
      return apiJson(
        {
          error: {
            code: "invalid_stage",
            message: "stage is not a recognized email lookup stage.",
          },
        },
        { status: 400 },
      );
    }
    const lookup = await getEmailReconScan(id);
    if (!lookup || lookup.userId !== principal.userId) {
      return apiJson(
        {
          error: {
            code: "not_found",
            message: "This email lookup does not exist.",
          },
        },
        { status: 404 },
      );
    }
    const internalResponse = await runEmailReconStageRequest(
      new Request(new URL("/api/email-recon", request.url), {
        body: JSON.stringify({
          email: lookup.email,
          scanId: lookup.id,
          stage,
        }),
        headers: { "content-type": "application/json" },
        method: "POST",
      }),
      {
        apiKeyId: principal.apiKeyId,
        requestedVia: "api",
        userId: principal.userId,
      },
    );
    const payload = await internalResponse.json();
    if (!internalResponse.ok) {
      return apiJson(
        {
          error: {
            code:
              internalResponse.status === 409
                ? "stage_not_ready"
                : "email_lookup_stage_failed",
            message: readErrorMessage(payload),
          },
        },
        { status: internalResponse.status },
      );
    }
    return apiJson(
      {
        data: payload,
        links: {
          self: new URL(
            `/api/v1/email-lookups/${lookup.id}`,
            request.url,
          ).toString(),
        },
      },
      { status: internalResponse.status },
    );
  } catch (error) {
    return apiError(error);
  }
}

function emailStage(value: string): EmailReconStageId | null {
  return EMAIL_RECON_STAGE_IDS.find((stage) => stage === value) ?? null;
}

function readErrorMessage(payload: unknown): string {
  if (typeof payload === "object" && payload !== null) {
    const error = Reflect.get(payload, "error");
    if (typeof error === "string") return error;
  }
  return "SenderStack could not complete this email lookup stage.";
}
