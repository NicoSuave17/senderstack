import { runEmailReconStageRequest } from "@/app/api/email-recon/route";
import { authenticateApiKey } from "@/lib/auth/api-keys";
import {
  apiJson,
  apiRequestError,
  ApiRequestError,
  boundedJsonBody,
} from "@/lib/api/http";

export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:write", {
      scanRequest: true,
    });
    const payload = (await boundedJsonBody(request)) as { email?: unknown };
    if (typeof payload.email !== "string") {
      throw new ApiRequestError("email is required.");
    }
    const internalResponse = await runEmailReconStageRequest(
      new Request(new URL("/api/email-recon", request.url), {
        body: JSON.stringify({
          email: payload.email,
          stage: "email-foundation",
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
    const payloadResult = await internalResponse.json();
    if (!internalResponse.ok) {
      return apiJson(payloadResult, { status: internalResponse.status });
    }
    const scanId = readString(payloadResult, "scanId");
    if (!scanId) throw new Error("The lookup did not return an identifier.");
    const links = emailLookupLinks(request, scanId);
    return apiJson(
      { data: payloadResult, links },
      { headers: { location: links.self }, status: 202 },
    );
  } catch (error) {
    return apiRequestError(error);
  }
}

function emailLookupLinks(request: Request, scanId: string) {
  return {
    self: new URL(`/api/v1/email-lookups/${scanId}`, request.url).toString(),
    stage: new URL(
      `/api/v1/email-lookups/${scanId}/stages/{stage}`,
      request.url,
    ).toString(),
  };
}

function readString(value: unknown, key: string): string | null {
  if (typeof value !== "object" || value === null) return null;
  const selected = Reflect.get(value, key);
  return typeof selected === "string" ? selected : null;
}
