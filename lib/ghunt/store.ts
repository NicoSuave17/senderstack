import { ensureSchema, getD1 } from "@/db";
import { buildGhuntEmailLookupResult } from "./result";
import type {
  GhuntEmailHistoryItem,
  GhuntEmailLookupResult,
} from "./types";

type LookupRow = {
  email: string;
  id: string;
  result_json: string;
};

export async function saveGhuntEmailLookup(
  email: string,
  bridgePayload: unknown,
  attribution: {
    userId: string | null;
  },
): Promise<{ lookupId: string; result: GhuntEmailLookupResult }> {
  await ensureSchema();
  const d1 = getD1();
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  const existing = await d1
    .prepare(
      `
        SELECT MIN(checked_at) AS first_seen
        FROM ghunt_email_lookups
        WHERE email = ?1
      `,
    )
    .bind(email)
    .first<{ first_seen: number | null }>();
  const firstSeen = existing?.first_seen ?? now;
  const result = buildGhuntEmailLookupResult(email, bridgePayload, {
    firstSeenAt: new Date(firstSeen).toISOString(),
    lastCheckedAt: nowIso,
  });
  const lookupId = crypto.randomUUID();
  const statements: D1PreparedStatement[] = [
    d1
      .prepare(
        `
          INSERT INTO ghunt_email_lookups (
            id, email, status, result_json, user_id, checked_at
          )
          VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        `,
      )
      .bind(
        lookupId,
        email,
        result.status,
        JSON.stringify(result),
        attribution.userId,
        now,
      ),
  ];

  if (result.profile) {
    const profile = result.profile;
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO ghunt_email_profiles (
              email, gaia_id, profile_json, first_seen, last_seen
            )
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(email) DO UPDATE SET
              gaia_id = excluded.gaia_id,
              profile_json = excluded.profile_json,
              last_seen = excluded.last_seen
          `,
        )
        .bind(
          email,
          profile.gaiaId,
          JSON.stringify(profile),
          firstSeen,
          now,
        ),
    );
  }

  await d1.batch(statements);
  return { lookupId, result };
}

export async function getGhuntEmailLookup(
  lookupId: string,
  userId: string | null,
  includeUnowned = false,
): Promise<GhuntEmailLookupResult | null> {
  await ensureSchema();
  const row = includeUnowned
    ? await getD1()
        .prepare(
          `
            SELECT id, email, result_json
            FROM ghunt_email_lookups
            WHERE id = ?1
          `,
        )
        .bind(lookupId)
        .first<LookupRow>()
    : await getD1()
        .prepare(
          `
            SELECT id, email, result_json
            FROM ghunt_email_lookups
            WHERE id = ?1 AND user_id = ?2
          `,
        )
        .bind(lookupId, userId)
        .first<LookupRow>();
  return safeParse(row?.result_json ?? null);
}

export async function listGhuntEmailHistory(
  userId: string | null,
  options: { includeUnowned?: boolean; limit?: number } = {},
): Promise<GhuntEmailHistoryItem[]> {
  await ensureSchema();
  const limit = Math.min(100, Math.max(1, options.limit ?? 20));
  const rows = options.includeUnowned
    ? await getD1()
        .prepare(
          `
            SELECT id, email, result_json
            FROM ghunt_email_lookups
            ORDER BY checked_at DESC
            LIMIT ?1
          `,
        )
        .bind(limit)
        .all<LookupRow>()
    : await getD1()
        .prepare(
          `
            SELECT id, email, result_json
            FROM ghunt_email_lookups
            WHERE user_id = ?1
            ORDER BY checked_at DESC
            LIMIT ?2
          `,
        )
        .bind(userId, limit)
        .all<LookupRow>();

  return rows.results.flatMap((row) => {
    const result = safeParse(row.result_json);
    if (!result) return [];
    return [
      {
        accountType: result.profile?.accountType ?? null,
        checkedAt: result.lastCheckedAt,
        displayName: result.profile?.displayName ?? null,
        email: row.email,
        gaiaId: result.profile?.gaiaId ?? null,
        lookupId: row.id,
        status: result.status,
        warningCount: result.warnings.length,
      },
    ];
  });
}

function safeParse(value: string | null): GhuntEmailLookupResult | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(value) as Partial<GhuntEmailLookupResult>;
    return parsed.provider === "ghunt" && parsed.schemaVersion === 1
      ? (parsed as GhuntEmailLookupResult)
      : null;
  } catch {
    return null;
  }
}
