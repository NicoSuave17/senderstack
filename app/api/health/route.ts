import { ensureSchema, getD1 } from "@/db";
import { runtimeValue } from "@/lib/auth/runtime";

export const dynamic = "force-dynamic";

export async function GET(): Promise<Response> {
  try {
    await ensureSchema();
    const result = await getD1()
      .prepare("SELECT COUNT(*) AS domain_count FROM domains")
      .first<{ domain_count: number }>();

    return Response.json(
      {
        database: "connected",
        domainCount: result?.domain_count ?? 0,
        integrations: {
          spiderConfigured: Boolean(runtimeValue("SPIDER_API_KEY")),
        },
        service: "domain-intelligence",
        status: "ok",
      },
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "health_check_failed",
        message: error instanceof Error ? error.message : "Unknown error",
      }),
    );
    return Response.json(
      {
        database: "unavailable",
        service: "domain-intelligence",
        status: "error",
      },
      { status: 503 },
    );
  }
}
