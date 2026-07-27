import { getReconScan, scanReadyStages } from "@/lib/recon/session";
import { reconProgress } from "@/lib/recon/plan";
import { POST } from "@/app/api/domains/route";
import { requireWebAccess, webAccessError } from "@/lib/auth/web";

export const dynamic = "force-dynamic";

export { POST };

export async function GET(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request);
    const scanId = new URL(request.url).searchParams.get("scanId");
    if (!scanId) {
      return Response.json({ error: "scanId is required." }, { status: 400 });
    }

    const scan = await getReconScan(scanId);
    if (
      !scan ||
      (!access.localDevelopment && scan.userId !== access.user?.id)
    ) {
      return Response.json(
        { error: "This scan session does not exist or has expired." },
        { status: 404 },
      );
    }

    return Response.json(
      {
        completedStages: scan.completedStages,
        domain: scan.domain,
        progress: reconProgress(scan.completedStages),
        readyStages: scanReadyStages(scan),
        result: scan.result,
        scanId: scan.id,
        status: scan.status,
      },
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    return webAccessError(error);
  }
}
