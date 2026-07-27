import { runScanStageRequest } from "@/app/api/domains/route";
import { authenticateApiKey } from "@/lib/auth/api-keys";
import {
  apiJson,
  apiRequestError,
  ApiRequestError,
  boundedJsonBody,
} from "@/lib/api/http";

export const dynamic = "force-dynamic";

type CreateScanBody = {
  domain?: unknown;
};

export async function POST(request: Request): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:write", {
      scanRequest: true,
    });
    const payload = (await boundedJsonBody(request)) as CreateScanBody;
    if (typeof payload.domain !== "string") {
      throw new ApiRequestError("domain is required.");
    }

    const internalResponse = await runScanStageRequest(
      new Request(new URL("/api/domains", request.url), {
        body: JSON.stringify({
          domain: payload.domain,
          stage: "foundation",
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
    const internalPayload = await internalResponse.json();
    if (!internalResponse.ok) {
      return apiJson(internalPayload, { status: internalResponse.status });
    }
    const scanId = readString(internalPayload, "scanId");
    if (!scanId) {
      throw new Error("The scan did not return an identifier.");
    }
    return apiJson(
      {
        data: internalPayload,
        links: scanLinks(request, scanId),
      },
      {
        headers: { location: scanLinks(request, scanId).self },
        status: 202,
      },
    );
  } catch (error) {
    return apiRequestError(error);
  }
}

function scanLinks(request: Request, scanId: string) {
  return {
    self: new URL(`/api/v1/scans/${scanId}`, request.url).toString(),
    stage: new URL(
      `/api/v1/scans/${scanId}/stages/{stage}`,
      request.url,
    ).toString(),
  };
}

function readString(value: unknown, key: string): string | null {
  if (typeof value !== "object" || value === null) return null;
  const selected = Reflect.get(value, key);
  return typeof selected === "string" ? selected : null;
}
