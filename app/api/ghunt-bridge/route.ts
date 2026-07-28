import { requireSameOrigin } from "@/lib/auth/session";
import { normalizeGhuntBridgeUrl } from "@/lib/ghunt/browser";

export const dynamic = "force-dynamic";

const LOCAL_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const HEALTH_TIMEOUT_MS = 12_000;
const LOOKUP_TIMEOUT_MS = 95_000;

export async function GET(request: Request): Promise<Response> {
  try {
    requireLocalSenderStack(request);
    const requestUrl = new URL(request.url);
    const bridgeUrl = normalizeGhuntBridgeUrl(
      requestUrl.searchParams.get("bridgeUrl") ?? "",
    );
    const authorization = request.headers.get("authorization")?.trim() ?? "";
    if (!authorization.startsWith("Bearer ")) {
      return Response.json(
        { error: "The local bridge pairing token is required." },
        { status: 401 },
      );
    }
    return await forwardBridgeRequest(
      new URL("/health", bridgeUrl),
      {
        headers: {
          authorization,
          "cache-control": "no-store",
        },
        method: "GET",
        signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
      },
    );
  } catch (error) {
    return bridgeRelayError(error);
  }
}

export async function POST(request: Request): Promise<Response> {
  try {
    requireLocalSenderStack(request);
    requireSameOrigin(request);
    const body = (await request.json()) as {
      bridgeUrl?: unknown;
      email?: unknown;
      token?: unknown;
    };
    const bridgeUrl = normalizeGhuntBridgeUrl(
      typeof body.bridgeUrl === "string" ? body.bridgeUrl : "",
    );
    const email = typeof body.email === "string" ? body.email.trim() : "";
    const token = typeof body.token === "string" ? body.token.trim() : "";
    if (!email || !token) {
      return Response.json(
        { error: "The local bridge email and pairing token are required." },
        { status: 400 },
      );
    }

    return await forwardBridgeRequest(
      new URL("/google-profile", bridgeUrl),
      {
        body: JSON.stringify({ email }),
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        method: "POST",
        signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS),
      },
    );
  } catch (error) {
    return bridgeRelayError(error);
  }
}

async function forwardBridgeRequest(
  url: URL,
  init: RequestInit,
): Promise<Response> {
  const response = await fetch(url, init);
  const body = await response.text();
  return new Response(body, {
    headers: {
      "cache-control": "no-store",
      "content-type":
        response.headers.get("content-type") ??
        "application/json; charset=utf-8",
    },
    status: response.status,
  });
}

function requireLocalSenderStack(request: Request): void {
  const hostname = new URL(request.url).hostname.toLowerCase();
  if (!LOCAL_HOSTS.has(hostname)) {
    throw new Error(
      "The GHunt relay is only available when SenderStack runs locally.",
    );
  }
}

function bridgeRelayError(error: unknown): Response {
  const message =
    error instanceof Error
      ? error.message
      : "The local SenderStack process could not reach the GHunt bridge.";
  const status = message.includes("only available") ? 403 : 502;
  return Response.json(
    { error: message },
    {
      headers: { "cache-control": "no-store" },
      status,
    },
  );
}
