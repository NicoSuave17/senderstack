import { authenticateApiKey } from "@/lib/auth/api-keys";
import {
  apiJson,
  apiRequestError,
  ApiRequestError,
  boundedJsonBody,
} from "@/lib/api/http";
import {
  startUrlCrawl,
  UrlInventoryAccessError,
} from "@/lib/url-inventory/store";

export const dynamic = "force-dynamic";

export async function POST(request: Request): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:write", {
      scanRequest: true,
    });
    const payload = (await boundedJsonBody(request)) as {
      domain?: unknown;
      maxDepth?: unknown;
      maxPages?: unknown;
    };
    if (typeof payload.domain !== "string") {
      throw new ApiRequestError("domain is required.");
    }
    const result = await startUrlCrawl(
      payload.domain,
      { ...principal, allowAnyDomain: false },
      {
        maxDepth: optionalNumber(payload.maxDepth),
        maxPages: optionalNumber(payload.maxPages),
      },
    );
    if (!result.session) throw new Error("The crawl did not return a session.");
    const links = crawlLinks(request, result.session.crawlId);
    return apiJson(
      { data: result, links },
      { headers: { location: links.self }, status: 202 },
    );
  } catch (error) {
    if (error instanceof UrlInventoryAccessError) {
      return apiJson(
        { error: { code: "url_crawl_unavailable", message: error.message } },
        { status: error.status },
      );
    }
    return apiRequestError(error);
  }
}

function optionalNumber(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number") {
    throw new ApiRequestError("Crawl limits must be numbers.");
  }
  return value;
}

function crawlLinks(request: Request, id: string) {
  return {
    advance: new URL(`/api/v1/url-crawls/${id}/advance`, request.url).toString(),
    self: new URL(`/api/v1/url-crawls/${id}`, request.url).toString(),
  };
}
