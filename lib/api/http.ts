import { ApiLimitError } from "@/lib/auth/api-keys";
import { AuthenticationError } from "@/lib/auth/session";

export function apiJson(
  value: unknown,
  init: ResponseInit = {},
): Response {
  const headers = new Headers(init.headers);
  headers.set("cache-control", "no-store");
  headers.set("content-type", "application/json");
  headers.set("x-senderstack-api-version", "2026-08-02");
  return Response.json(value, { ...init, headers });
}

export function apiError(error: unknown): Response {
  if (error instanceof ApiLimitError) {
    return apiJson(
      {
        error: {
          code: "rate_limit_exceeded",
          message: error.message,
        },
      },
      {
        headers: {
          "retry-after": String(error.retryAfterSeconds),
        },
        status: 429,
      },
    );
  }
  if (error instanceof AuthenticationError) {
    return apiJson(
      {
        error: {
          code:
            error.status === 403 ? "insufficient_scope" : "unauthorized",
          message: error.message,
        },
      },
      { status: error.status },
    );
  }
  console.error(
    JSON.stringify({
      event: "public_api_failed",
      message: error instanceof Error ? error.message : "Unknown error",
    }),
  );
  return apiJson(
    {
      error: {
        code: "internal_error",
        message: "SenderStack could not complete this API request.",
      },
    },
    { status: 500 },
  );
}

export async function boundedJsonBody(
  request: Request,
  maxBytes = 4_096,
): Promise<unknown> {
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > maxBytes) {
    throw new ApiRequestError("Request body is too large.", 413);
  }
  const text = await request.text();
  if (text.length > maxBytes) {
    throw new ApiRequestError("Request body is too large.", 413);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ApiRequestError("Send a valid JSON request.", 400);
  }
}

export class ApiRequestError extends Error {
  readonly status: number;

  constructor(message: string, status = 400) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
  }
}

export function apiRequestError(error: unknown): Response {
  if (error instanceof ApiRequestError) {
    return apiJson(
      {
        error: {
          code: error.status === 413 ? "body_too_large" : "invalid_request",
          message: error.message,
        },
      },
      { status: error.status },
    );
  }
  return apiError(error);
}
