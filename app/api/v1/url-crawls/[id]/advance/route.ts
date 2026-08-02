import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson } from "@/lib/api/http";
import { advanceUrlCrawl } from "@/lib/url-inventory/crawler";
import { UrlInventoryAccessError } from "@/lib/url-inventory/store";

export const dynamic = "force-dynamic";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:write");
    const { id } = await context.params;
    const result = await advanceUrlCrawl(id, {
      ...principal,
      allowAnyDomain: false,
    });
    return apiJson({
      data: result,
      links: {
        self: new URL(`/api/v1/url-crawls/${id}`, request.url).toString(),
      },
    });
  } catch (error) {
    if (error instanceof UrlInventoryAccessError) {
      return apiJson(
        {
          error: {
            code: error.status === 409 ? "crawl_busy" : "not_found",
            message: error.message,
          },
        },
        { status: error.status },
      );
    }
    return apiError(error);
  }
}
