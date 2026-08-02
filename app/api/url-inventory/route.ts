import { DomainInputError } from "@/lib/domain";
import {
  requireWebAccess,
  webAccessError,
} from "@/lib/auth/web";
import { AuthenticationError } from "@/lib/auth/session";
import { advanceUrlCrawl } from "@/lib/url-inventory/crawler";
import {
  readLatestUrlInventory,
  startUrlCrawl,
  UrlInventoryAccessError,
  type UrlCrawlPrincipal,
} from "@/lib/url-inventory/store";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 4_096;

export async function GET(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request);
    const domain = new URL(request.url).searchParams.get("domain");
    if (!domain) {
      return json({ error: "domain is required." }, 400);
    }
    return json(
      await readLatestUrlInventory(domain, principal(access)),
      200,
    );
  } catch (error) {
    return routeError(error);
  }
}

export async function POST(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request, { mutation: true });
    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (declaredLength > MAX_BODY_BYTES) {
      return json({ error: "Request body is too large." }, 413);
    }
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) {
      return json({ error: "Request body is too large." }, 413);
    }
    const payload = JSON.parse(text) as {
      action?: unknown;
      crawlId?: unknown;
      domain?: unknown;
      maxDepth?: unknown;
      maxPages?: unknown;
    };
    const crawlPrincipal = principal(access);
    if (payload.action === "start") {
      if (typeof payload.domain !== "string") {
        return json({ error: "domain is required." }, 400);
      }
      return json(
        await startUrlCrawl(payload.domain, crawlPrincipal, {
          maxDepth: optionalNumber(payload.maxDepth),
          maxPages: optionalNumber(payload.maxPages),
        }),
        202,
      );
    }
    if (payload.action === "advance") {
      if (typeof payload.crawlId !== "string") {
        return json({ error: "crawlId is required." }, 400);
      }
      return json(await advanceUrlCrawl(payload.crawlId, crawlPrincipal), 200);
    }
    return json({ error: "action must be start or advance." }, 400);
  } catch (error) {
    return routeError(error);
  }
}

function principal(access: Awaited<ReturnType<typeof requireWebAccess>>): UrlCrawlPrincipal {
  return {
    allowAnyDomain: access.localDevelopment,
    apiKeyId: null,
    userId: access.user?.id ?? null,
  };
}

function optionalNumber(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number") {
    throw new UrlInventoryAccessError("Crawl limits must be numbers.", 400);
  }
  return value;
}

function routeError(error: unknown): Response {
  if (error instanceof AuthenticationError) return webAccessError(error);
  if (error instanceof DomainInputError) return json({ error: error.message }, 400);
  if (error instanceof UrlInventoryAccessError) {
    return json({ error: error.message }, error.status);
  }
  if (error instanceof SyntaxError) {
    return json({ error: "Send a valid JSON request." }, 400);
  }
  console.error(
    JSON.stringify({
      event: "url_inventory_failed",
      message: error instanceof Error ? error.message : "Unknown error",
    }),
  );
  return json(
    {
      error:
        error instanceof Error
          ? error.message
          : "SenderStack could not process this URL inventory.",
    },
    500,
  );
}

function json(value: unknown, status: number): Response {
  return Response.json(value, {
    headers: { "cache-control": "no-store" },
    status,
  });
}
