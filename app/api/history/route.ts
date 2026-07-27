import { DomainInputError, normalizeDomainInput } from "@/lib/domain";
import {
  domainChangeHistory,
  domainsForAnalyticsId,
  domainsUsingTechnology,
  lookupPassiveDns,
  passiveDnsForDomain,
  subdomainsForDomain,
  technologyHistory,
} from "@/lib/history";
import { requireWebAccess, webAccessError } from "@/lib/auth/web";
import { AuthenticationError } from "@/lib/auth/session";

export const dynamic = "force-dynamic";

const MAX_IDENTIFIER_LENGTH = 160;

export async function GET(request: Request): Promise<Response> {
  try {
    await requireWebAccess(request);
    const url = new URL(request.url);
    const domain = url.searchParams.get("domain");
    const hostname = url.searchParams.get("hostname");
    const analyticsId = url.searchParams.get("analyticsId");
    const technologyId = url.searchParams.get("technologyId");
    const selected = [domain, hostname, analyticsId, technologyId].filter(
      (value) => value !== null,
    );
    if (selected.length !== 1) {
      return Response.json(
        {
          error:
            "Choose exactly one query: domain, hostname, analyticsId, or technologyId.",
        },
        { status: 400 },
      );
    }

    if (domain) {
      const normalized = normalizeDomainInput(domain);
      const [changes, passiveDns, subdomains, technologies] = await Promise.all([
        domainChangeHistory(normalized),
        passiveDnsForDomain(normalized),
        subdomainsForDomain(normalized),
        technologyHistory(normalized),
      ]);
      return noStore({
        changes,
        domain: normalized,
        passiveDns,
        subdomains,
        technologies,
      });
    }

    if (hostname) {
      const normalized = normalizeDomainInput(hostname);
      return noStore({
        hostname: normalized,
        passiveDns: await lookupPassiveDns(normalized),
      });
    }

    if (analyticsId) {
      const normalized = validateIdentifier(analyticsId, "analyticsId").toUpperCase();
      return noStore({
        analyticsId: normalized,
        domains: await domainsForAnalyticsId(normalized),
      });
    }

    const normalized = validateIdentifier(
      technologyId as string,
      "technologyId",
    );
    return noStore({
      domains: await domainsUsingTechnology(normalized),
      technologyId: normalized,
    });
  } catch (error) {
    if (error instanceof AuthenticationError) {
      return webAccessError(error);
    }
    const inputError =
      error instanceof DomainInputError ||
      (error instanceof Error && error.name === "HistoryInputError");
    if (!inputError) {
      console.error(
        JSON.stringify({
          event: "history_query_failed",
          message: error instanceof Error ? error.message : "Unknown error",
        }),
      );
    }
    return Response.json(
      {
        error: inputError
          ? error instanceof Error
            ? error.message
            : "The history query is invalid."
          : "Historical intelligence is temporarily unavailable.",
      },
      { status: inputError ? 400 : 500 },
    );
  }
}

function validateIdentifier(value: string, field: string): string {
  const normalized = value.trim();
  if (
    normalized.length === 0 ||
    normalized.length > MAX_IDENTIFIER_LENGTH ||
    !/^[a-z0-9._:-]+$/i.test(normalized)
  ) {
    const error = new Error(
      `${field} must be a valid identifier no longer than ${MAX_IDENTIFIER_LENGTH} characters.`,
    );
    error.name = "HistoryInputError";
    throw error;
  }
  return normalized;
}

function noStore(value: unknown): Response {
  return Response.json(value, {
    headers: { "cache-control": "no-store" },
  });
}
