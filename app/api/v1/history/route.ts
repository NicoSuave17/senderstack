import { authenticateApiKey } from "@/lib/auth/api-keys";
import { apiError, apiJson, ApiRequestError } from "@/lib/api/http";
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

export const dynamic = "force-dynamic";

const MAX_IDENTIFIER_LENGTH = 160;

export async function GET(request: Request): Promise<Response> {
  try {
    await authenticateApiKey(request, "history:read");
    const url = new URL(request.url);
    const domain = url.searchParams.get("domain");
    const hostname = url.searchParams.get("hostname");
    const analyticsId = url.searchParams.get("analyticsId");
    const technologyId = url.searchParams.get("technologyId");
    const selected = [domain, hostname, analyticsId, technologyId].filter(
      (value) => value !== null,
    );
    if (selected.length !== 1) {
      throw new ApiRequestError(
        "Choose exactly one query: domain, hostname, analyticsId, or technologyId.",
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
      return apiJson({
        data: {
          changes,
          domain: normalized,
          passiveDns,
          subdomains,
          technologies,
        },
      });
    }
    if (hostname) {
      const normalized = normalizeDomainInput(hostname);
      return apiJson({
        data: {
          hostname: normalized,
          passiveDns: await lookupPassiveDns(normalized),
        },
      });
    }
    if (analyticsId) {
      const normalized = identifier(analyticsId, "analyticsId").toUpperCase();
      return apiJson({
        data: {
          analyticsId: normalized,
          domains: await domainsForAnalyticsId(normalized),
        },
      });
    }
    const normalized = identifier(technologyId as string, "technologyId");
    return apiJson({
      data: {
        domains: await domainsUsingTechnology(normalized),
        technologyId: normalized,
      },
    });
  } catch (error) {
    if (error instanceof DomainInputError) {
      return apiJson(
        {
          error: { code: "invalid_request", message: error.message },
        },
        { status: 400 },
      );
    }
    if (error instanceof ApiRequestError) {
      return apiJson(
        {
          error: { code: "invalid_request", message: error.message },
        },
        { status: error.status },
      );
    }
    return apiError(error);
  }
}

function identifier(value: string, field: string): string {
  const normalized = value.trim();
  if (
    normalized.length === 0 ||
    normalized.length > MAX_IDENTIFIER_LENGTH ||
    !/^[a-z0-9._:-]+$/i.test(normalized)
  ) {
    throw new ApiRequestError(
      `${field} must be a valid identifier no longer than ${MAX_IDENTIFIER_LENGTH} characters.`,
    );
  }
  return normalized;
}
