import { runScanStageRequest } from "@/app/api/domains/route";
import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson } from "@/lib/api/http";
import { getReconScan } from "@/lib/recon/session";
import {
  RECON_STAGE_IDS,
  type ReconStageId,
} from "@/lib/recon/types";

export const dynamic = "force-dynamic";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string; stage: string }> },
): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:write");
    const { id, stage: rawStage } = await context.params;
    const stage = reconStage(rawStage);
    if (!stage) {
      return apiJson(
        {
          error: {
            code: "invalid_stage",
            message: "stage is not a recognized scan stage.",
          },
        },
        { status: 400 },
      );
    }
    const scan = await getReconScan(id);
    if (!scan || scan.userId !== principal.userId) {
      return apiJson(
        {
          error: {
            code: "not_found",
            message: "This scan does not exist.",
          },
        },
        { status: 404 },
      );
    }
    const internalResponse = await runScanStageRequest(
      new Request(new URL("/api/domains", request.url), {
        body: JSON.stringify({
          domain: scan.domain,
          scanId: scan.id,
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
                : "scan_stage_failed",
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
          self: new URL(`/api/v1/scans/${scan.id}`, request.url).toString(),
        },
      },
      { status: internalResponse.status },
    );
  } catch (error) {
    return apiError(error);
  }
}

function readErrorMessage(payload: unknown): string {
  if (typeof payload === "object" && payload !== null) {
    const error = Reflect.get(payload, "error");
    if (typeof error === "string") return error;
  }
  return "SenderStack could not complete this scan stage.";
}

function reconStage(value: string): ReconStageId | null {
  return RECON_STAGE_IDS.find((stage) => stage === value) ?? null;
}
