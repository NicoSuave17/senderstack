import type { EmailReconContext, JsonFetchResult } from "./context";
import { fetchJson } from "./context";
import type { PasteRecord } from "./types";

const INTELX_SEARCH_URL = "https://2.intelx.io/phonebook/search";
const BROWSER_USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

type IntelXSearchResponse = {
  status?: number;
  id?: string;
  records?: Array<{
    type?: string;
    values?: Array<{
      "email address"?: string;
      url?: string;
      title?: string;
      date?: string;
    }>;
  }>;
};

export type PasteLookupResult = {
  pastes: PasteRecord[];
  sourcesQueried: number;
};

export async function lookupPastes(
  email: string,
  context: EmailReconContext,
  intelxKey?: string,
): Promise<PasteLookupResult> {
  if (!intelxKey) {
    context.warnings.add(
      "paste: IntelX key not configured. Paste lookup limited to HIBP results.",
    );
    return { pastes: [], sourcesQueried: 0 };
  }

  const intelxPastes = await lookupIntelX(email, intelxKey, context);
  return {
    pastes: intelxPastes,
    sourcesQueried: 1,
  };
}

async function lookupIntelX(
  email: string,
  apiKey: string,
  context: EmailReconContext,
): Promise<PasteRecord[]> {
  const jsonResult: JsonFetchResult<IntelXSearchResponse> = await fetchJson(
    INTELX_SEARCH_URL,
    context,
    {
      headers: {
        "x-key": apiKey,
        "user-agent": BROWSER_USER_AGENT,
        "content-type": "application/json",
      },
      timeoutMs: 12_000,
    },
  );

  for (const warning of jsonResult.warnings) {
    context.warnings.add(`intelx: ${warning}`);
  }

  if (jsonResult.statusCode === 429) {
    context.warnings.add(
      "intelx: rate-limited (HTTP 429). Paste lookup incomplete.",
    );
    return [];
  }

  if (!jsonResult.data?.records) {
    return [];
  }

  const pastes: PasteRecord[] = [];
  for (const record of jsonResult.data.records) {
    if (!record.values) continue;
    for (const value of record.values) {
      if (
        !value["email address"]?.toLowerCase().includes(email.toLowerCase())
      ) {
        continue;
      }
      pastes.push({
        source: record.type ?? "intelx",
        title: value.title ?? null,
        date: value.date ?? null,
        url: value.url ?? "https://intelx.io",
        excerpt: null,
      });
    }
  }

  return deduplicatePastes(pastes);
}

function deduplicatePastes(pastes: PasteRecord[]): PasteRecord[] {
  const seen = new Set<string>();
  const result: PasteRecord[] = [];
  for (const paste of pastes) {
    const key = `${paste.source}:${paste.url}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(paste);
  }
  return result;
}
