import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson } from "@/lib/api/http";
import {
  readUrlInventory,
  UrlInventoryAccessError,
} from "@/lib/url-inventory/store";

export const dynamic = "force-dynamic";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> },
): Promise<Response> {
  try {
    const principal = await authenticateApiKey(request, "scans:read");
    const { id } = await context.params;
    const result = await readUrlInventory(id, {
      ...principal,
      allowAnyDomain: false,
    });
    return apiJson({
      data: result,
      links: {
        advance: new URL(`/api/v1/url-crawls/${id}/advance`, request.url).toString(),
        self: new URL(`/api/v1/url-crawls/${id}`, request.url).toString(),
      },
    });
  } catch (error) {
    if (error instanceof UrlInventoryAccessError) {
      return apiJson(
        { error: { code: "not_found", message: error.message } },
        { status: error.status },
      );
    }
    return apiError(error);
  }
}
