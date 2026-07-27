import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson } from "@/lib/api/http";
import {
  emailReconProgress,
  emailReconReadyStages,
  getEmailReconScan,
} from "@/lib/email-recon/session";

export const dynamic = "force-dynamic";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:read");
    const { id } = await context.params;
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
    return apiJson({
      data: {
        completedStages: lookup.completedStages,
        email: lookup.email,
        progress: emailReconProgress(lookup.completedStages),
        readyStages: emailReconReadyStages(lookup),
        result: lookup.result,
        scanId: lookup.id,
        status: lookup.status,
      },
      links: {
        self: new URL(
          `/api/v1/email-lookups/${lookup.id}`,
          request.url,
        ).toString(),
        stage: new URL(
          `/api/v1/email-lookups/${lookup.id}/stages/{stage}`,
          request.url,
        ).toString(),
      },
    });
  } catch (error) {
    return apiError(error);
  }
}
