import type { EmailReconContext, JsonFetchResult } from "./context";
import { fetchJson } from "./context";
import type { BreachRecord, BreachSource, PasteRecord } from "./types";

const HIBP_UNIFIED_URL = "https://haveibeenpwned.com/unifiedsearch/";
const BROWSER_USER_AGENT =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

type HibpBreach = {
  Name: string;
  Title?: string;
  Domain?: string;
  BreachDate?: string;
  Description?: string;
  DataClasses?: string[];
  IsVerified?: boolean;
  IsFabricated?: boolean;
  IsRetired?: boolean;
  IsSpamList?: boolean;
};

type HibpPaste = {
  Source?: string;
  Id?: string;
  Title?: string;
  Date?: string;
  EmailCount?: number;
};

type HibpUnifiedResponse = {
  Breaches?: HibpBreach[];
  Pastes?: HibpPaste[];
};

export type BreachLookupResult = {
  breaches: BreachRecord[];
  pastes: PasteRecord[];
  sourcesQueried: number;
};

export async function lookupBreaches(
  email: string,
  context: EmailReconContext,
): Promise<BreachLookupResult> {
  const breaches: BreachRecord[] = [];
  const pastes: PasteRecord[] = [];
  let sourcesQueried = 0;

  const hibpResult = await lookupHibp(email, context);
  sourcesQueried += 1;
  breaches.push(...hibpResult.breaches);
  pastes.push(...hibpResult.pastes);

  return {
    breaches: deduplicateBreaches(breaches),
    pastes: deduplicatePastes(pastes),
    sourcesQueried,
  };
}

async function lookupHibp(
  email: string,
  context: EmailReconContext,
): Promise<{ breaches: BreachRecord[]; pastes: PasteRecord[] }> {
  const url = `${HIBP_UNIFIED_URL}${encodeURIComponent(email)}`;
  const jsonResult: JsonFetchResult<HibpUnifiedResponse> = await fetchJson(
    url,
    context,
    {
      headers: {
        accept: "application/json",
        "user-agent": BROWSER_USER_AGENT,
      },
      timeoutMs: 12_000,
    },
  );

  for (const warning of jsonResult.warnings) {
    context.warnings.add(`hibp: ${warning}`);
  }

  if (jsonResult.statusCode === 404) {
    return { breaches: [], pastes: [] };
  }

  if (jsonResult.statusCode === 429) {
    context.warnings.add(
      "hibp: rate-limited (HTTP 429). Breach data incomplete for this lookup.",
    );
    return { breaches: [], pastes: [] };
  }

  if (!jsonResult.data) {
    return { breaches: [], pastes: [] };
  }

  const breaches: BreachRecord[] = (jsonResult.data.Breaches ?? [])
    .filter((b) => !b.IsRetired && !b.IsSpamList)
    .map((b) => hibpBreachToRecord(b, "hibp-public"));

  const pastes: PasteRecord[] = (jsonResult.data.Pastes ?? []).flatMap((p) => {
    if (!p.Id && !p.Title) return [];
    return [hibpPasteToRecord(p)];
  });

  return { breaches, pastes };
}

function hibpBreachToRecord(
  breach: HibpBreach,
  source: BreachSource,
): BreachRecord {
  return {
    breachName: breach.Name,
    breachDate: breach.BreachDate ?? null,
    dataClasses: breach.DataClasses ?? [],
    source,
    description: breach.Description ?? null,
    verified: breach.IsVerified ?? false,
  };
}

function hibpPasteToRecord(paste: HibpPaste): PasteRecord {
  const source = paste.Source ?? "unknown";
  const id = paste.Id ?? "";
  const url = id
    ? `https://${source.toLowerCase()}.com/${id}`
    : `https://${source.toLowerCase()}.com`;
  return {
    source,
    title: paste.Title ?? null,
    date: paste.Date ?? null,
    url,
    excerpt: null,
  };
}

function deduplicateBreaches(breaches: BreachRecord[]): BreachRecord[] {
  const seen = new Set<string>();
  const result: BreachRecord[] = [];
  for (const breach of breaches) {
    const key = `${breach.breachName}:${breach.source}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(breach);
  }
  return result;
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
