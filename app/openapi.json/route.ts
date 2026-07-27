import { senderStackOpenApi } from "@/lib/api/openapi";

export const dynamic = "force-dynamic";

export async function GET(request: Request): Promise<Response> {
  return Response.json(senderStackOpenApi(new URL(request.url).origin), {
    headers: {
      "access-control-allow-origin": "*",
      "cache-control": "public, max-age=300",
    },
  });
}
