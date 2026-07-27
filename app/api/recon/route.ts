import { getReconScan } from "@/lib/recon/session";
import { POST } from "@/app/api/domains/route";

export const dynamic = "force-dynamic";

export { POST };

export async function GET(request: Request): Promise<Response> {
  const scanId = new URL(request.url).searchParams.get("scanId");
  if (!scanId) {
    return Response.json({ error: "scanId is required." }, { status: 400 });
  }

  const scan = await getReconScan(scanId);
  if (!scan) {
    return Response.json(
      { error: "This scan session does not exist or has expired." },
      { status: 404 },
    );
  }

  return Response.json(
    {
      completedStages: scan.completedStages,
      domain: scan.domain,
      result: scan.result,
      scanId: scan.id,
      status: scan.status,
    },
    { headers: { "cache-control": "no-store" } },
  );
}
