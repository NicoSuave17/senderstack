import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson } from "@/lib/api/http";
import { getReconScan, scanReadyStages } from "@/lib/recon/session";
import { reconProgress } from "@/lib/recon/plan";

export const dynamic = "force-dynamic";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:read");
    const { id } = await context.params;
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
    return apiJson({
      data: {
        completedStages: scan.completedStages,
        domain: scan.domain,
        progress: reconProgress(scan.completedStages),
        readyStages: scanReadyStages(scan),
        result: scan.result,
        scanId: scan.id,
        status: scan.status,
      },
      links: {
        self: new URL(`/api/v1/scans/${scan.id}`, request.url).toString(),
        stage: new URL(
          `/api/v1/scans/${scan.id}/stages/{stage}`,
          request.url,
        ).toString(),
      },
    });
  } catch (error) {
    return apiError(error);
  }
}
