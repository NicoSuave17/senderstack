import { ensureSchema, getD1 } from "@/db";
import {
  EMAIL_RECON_STAGE_IDS,
  type EmailReconResult,
  type EmailReconHistoryItem,
  type EmailReconScanSession,
  type EmailReconStageId,
  type EmailReconStageResult,
} from "./types";

const SESSION_TTL_MS = 24 * 60 * 60 * 1_000;

type ScanRow = {
  api_key_id: string | null;
  email: string;
  id: string;
  provider_type: string;
  requested_via: string;
  result_json: string | null;
  started_at: number;
  status: EmailReconScanSession["status"];
  updated_at: number;
  user_id: string | null;
};

type StageRow = {
  result_json: string;
  stage: string;
};

export async function startEmailReconScan(
  email: string,
  providerType: string,
  attribution: {
    apiKeyId?: string | null;
    requestedVia?: "api" | "web";
    userId?: string | null;
  } = {},
): Promise<EmailReconScanSession> {
  await ensureSchema();
  const d1 = getD1();
  const now = Date.now();
  const session: EmailReconScanSession = {
    apiKeyId: attribution.apiKeyId ?? null,
    completedStages: [],
    email,
    id: crypto.randomUUID(),
    requestedVia: attribution.requestedVia ?? "web",
    result: null,
    stageResults: {},
    startedAt: now,
    status: "running",
    updatedAt: now,
    userId: attribution.userId ?? null,
  };

  await d1.batch([
    d1
      .prepare(
        `
          DELETE FROM email_lookup_stages
          WHERE email_lookup_id IN (
            SELECT id
            FROM email_lookups
            WHERE updated_at < ?1 AND status IN ('running', 'failed')
          )
        `,
      )
      .bind(now - SESSION_TTL_MS),
    d1
      .prepare(
        `
          DELETE FROM email_lookups
          WHERE updated_at < ?1 AND status IN ('running', 'failed')
        `,
      )
      .bind(now - SESSION_TTL_MS),
    d1
      .prepare(
        `
          INSERT INTO email_lookups (
            id, email, email_domain, provider_type, status, result_json,
            user_id, api_key_id, requested_via, started_at, updated_at
          )
          VALUES (?1, ?2, ?3, ?4, 'running', NULL, ?5, ?6, ?7, ?8, ?8)
        `,
      )
      .bind(
        session.id,
        email,
        email.split("@")[1] ?? "",
        providerType,
        session.userId,
        session.apiKeyId,
        session.requestedVia,
        now,
      ),
  ]);

  return session;
}

export async function getEmailReconScan(
  id: string,
): Promise<EmailReconScanSession | null> {
  await ensureSchema();
  const d1 = getD1();
  const row = await d1
    .prepare(
      `
        SELECT
          id, email, provider_type, status, result_json,
          user_id, api_key_id, requested_via,
          started_at, updated_at
        FROM email_lookups
        WHERE id = ?1
      `,
    )
    .bind(id)
    .first<ScanRow>();
  if (!row) return null;

  const stageRows = await d1
    .prepare(
      `
        SELECT stage, result_json
        FROM email_lookup_stages
        WHERE email_lookup_id = ?1
        ORDER BY completed_at ASC
      `,
    )
    .bind(id)
    .all<StageRow>();

  return fromRow(row, stageRows.results);
}

export async function saveEmailReconStage(
  scanId: string,
  stageResult: EmailReconStageResult,
  durationMs = 0,
): Promise<EmailReconScanSession> {
  const session = await getEmailReconScan(scanId);
  if (!session) throw new Error("This email lookup session no longer exists.");
  if (session.email !== stageResult.email) {
    throw new Error("The lookup session belongs to a different email.");
  }
  if (session.status !== "running") return session;
  if (session.stageResults[stageResult.stage]) return session;
  const missingDependencies = dependenciesForEmailStage(
    stageResult.stage,
  ).filter((stage) => !session.stageResults[stage]);
  if (missingDependencies.length > 0) {
    throw new Error(
      `Email lookup stage ${stageResult.stage} is waiting for: ${missingDependencies.join(", ")}.`,
    );
  }

  const now = Date.now();
  const d1 = getD1();

  await d1.batch([
    d1
      .prepare(
        `
          INSERT INTO email_lookup_stages (
            email_lookup_id, stage, result_json, duration_ms, completed_at
          )
          VALUES (?1, ?2, ?3, ?4, ?5)
          ON CONFLICT(email_lookup_id, stage) DO NOTHING
        `,
      )
      .bind(
        scanId,
        stageResult.stage,
        JSON.stringify(stageResult),
        Math.max(0, Math.round(durationMs)),
        now,
      ),
    d1.prepare(`
        UPDATE email_lookups
        SET updated_at = ?1
        WHERE id = ?2 AND status = 'running'
      `).bind(now, scanId),
  ]);

  const updated = await getEmailReconScan(scanId);
  if (!updated) throw new Error("This email lookup session no longer exists.");
  return updated;
}

export async function claimEmailReconFinalization(
  scanId: string,
): Promise<boolean> {
  await ensureSchema();
  const result = await getD1()
    .prepare(
      `
        UPDATE email_lookups
        SET status = 'finalizing', updated_at = ?1
        WHERE
          id = ?2
          AND status = 'running'
          AND (
            SELECT COUNT(*)
            FROM email_lookup_stages
            WHERE email_lookup_id = ?2
          ) = ?3
      `,
    )
    .bind(Date.now(), scanId, EMAIL_RECON_STAGE_IDS.length)
    .run();
  return result.meta.changes === 1;
}

export async function releaseEmailReconFinalization(
  scanId: string,
): Promise<void> {
  await ensureSchema();
  await getD1()
    .prepare(
      `
        UPDATE email_lookups
        SET status = 'running', updated_at = ?1
        WHERE id = ?2 AND status = 'finalizing'
      `,
    )
    .bind(Date.now(), scanId)
    .run();
}

export async function completeEmailReconScan(
  scanId: string,
  result: EmailReconResult,
): Promise<void> {
  await ensureSchema();
  const now = Date.now();
  const d1 = getD1();
  const statements: D1PreparedStatement[] = [
    d1.prepare(
      `
        UPDATE email_lookups
        SET status = 'complete', result_json = ?1, completed_at = ?2, updated_at = ?2
        WHERE id = ?3
      `,
    )
      .bind(JSON.stringify(result), now, scanId),
  ];

  if (result.breaches.length > 0) {
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO email_breach_records (
              id, email_lookup_id, breach_name, breach_date,
              data_classes_json, source, description, verified,
              first_seen, last_seen
            )
            SELECT
              json_extract(value, '$.id'),
              ?2,
              json_extract(value, '$.breachName'),
              json_extract(value, '$.breachDate'),
              json(json_extract(value, '$.dataClasses')),
              json_extract(value, '$.source'),
              json_extract(value, '$.description'),
              json_extract(value, '$.verified'),
              ?3,
              ?3
            FROM json_each(?1)
            WHERE true
            ON CONFLICT(email_lookup_id, breach_name, source) DO UPDATE SET
              breach_date = excluded.breach_date,
              data_classes_json = excluded.data_classes_json,
              description = excluded.description,
              verified = excluded.verified,
              last_seen = excluded.last_seen
          `,
        )
        .bind(
          JSON.stringify(
            result.breaches.map((breach) => ({
              ...breach,
              id: crypto.randomUUID(),
              verified: breach.verified ? 1 : 0,
            })),
          ),
          scanId,
          now,
        ),
    );
  }

  if (result.accountExistence.length > 0) {
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO email_account_enum (
              id, email, service_name, service_domain, account_exists,
              detection_method, evidence_json, recovery_email, recovery_phone,
              first_seen, last_seen, ttl_expires
            )
            SELECT
              json_extract(value, '$.id'),
              ?2,
              json_extract(value, '$.serviceName'),
              json_extract(value, '$.serviceDomain'),
              json_extract(value, '$.accountExists'),
              json_extract(value, '$.detectionMethod'),
              json(json_extract(value, '$.evidence')),
              json_extract(value, '$.recoveryEmail'),
              json_extract(value, '$.recoveryPhone'),
              ?3,
              ?3,
              ?4
            FROM json_each(?1)
            WHERE true
            ON CONFLICT(email, service_domain) DO UPDATE SET
              service_name = excluded.service_name,
              account_exists = excluded.account_exists,
              detection_method = excluded.detection_method,
              evidence_json = excluded.evidence_json,
              recovery_email = excluded.recovery_email,
              recovery_phone = excluded.recovery_phone,
              last_seen = excluded.last_seen,
              ttl_expires = excluded.ttl_expires
          `,
        )
        .bind(
          JSON.stringify(
            result.accountExistence.map((finding) => ({
              accountExists: finding.exists ? 1 : 0,
              detectionMethod: finding.detectionMethod,
              evidence: finding.evidence,
              id: crypto.randomUUID(),
              recoveryEmail: finding.partiallyObfuscatedRecoveryEmail,
              recoveryPhone: finding.partiallyObfuscatedRecoveryPhone,
              serviceDomain: finding.serviceDomain,
              serviceName: finding.serviceName,
            })),
          ),
          result.checkedEmail,
          now,
          now + 7 * 24 * 60 * 60 * 1_000,
        ),
    );
  }

  if (result.googleProfile) {
    const profile = result.googleProfile;
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO email_google_profiles (
              id, email, gaia_id, display_name, profile_photo_url, account_type,
              workspace_domain, services_json, youtube_channel_url,
              maps_reviews_public, maps_reviews_count, calendar_public,
              calendar_exposure_level, last_profile_edit, other_usernames_json,
              first_seen, last_seen, ttl_expires
            )
            VALUES (
              ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
              ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16, ?17
            )
            ON CONFLICT(email) DO UPDATE SET
              gaia_id = excluded.gaia_id,
              display_name = excluded.display_name,
              profile_photo_url = excluded.profile_photo_url,
              account_type = excluded.account_type,
              workspace_domain = excluded.workspace_domain,
              services_json = excluded.services_json,
              youtube_channel_url = excluded.youtube_channel_url,
              maps_reviews_public = excluded.maps_reviews_public,
              maps_reviews_count = excluded.maps_reviews_count,
              calendar_public = excluded.calendar_public,
              calendar_exposure_level = excluded.calendar_exposure_level,
              last_profile_edit = excluded.last_profile_edit,
              other_usernames_json = excluded.other_usernames_json,
              last_seen = excluded.last_seen,
              ttl_expires = excluded.ttl_expires
          `,
        )
        .bind(
          crypto.randomUUID(),
          result.checkedEmail,
          profile.gaiaId,
          profile.displayName,
          profile.profilePhotoUrl,
          profile.accountType,
          profile.workspaceDomain,
          JSON.stringify(profile.servicesActivated),
          profile.youtubeChannelUrl,
          profile.mapsReviewsPublic ? 1 : 0,
          profile.mapsReviewsCount,
          profile.calendarPublic ? 1 : 0,
          profile.calendarExposureLevel,
          profile.lastProfileEdit,
          JSON.stringify(profile.otherUsernames),
          now,
          now + 24 * 60 * 60 * 1_000,
        ),
    );
  }

  await d1.batch(statements);
}

export async function listEmailReconHistory(
  userId: string | null,
  options: { includeUnowned?: boolean; limit?: number } = {},
): Promise<EmailReconHistoryItem[]> {
  await ensureSchema();
  const limit = Math.min(100, Math.max(1, options.limit ?? 20));
  const query = options.includeUnowned
    ? getD1()
        .prepare(
          `
            SELECT id, email, result_json, completed_at
            FROM email_lookups
            WHERE status = 'complete' AND result_json IS NOT NULL
            ORDER BY completed_at DESC
            LIMIT ?1
          `,
        )
        .bind(limit)
    : getD1()
        .prepare(
          `
            SELECT id, email, result_json, completed_at
            FROM email_lookups
            WHERE
              status = 'complete'
              AND result_json IS NOT NULL
              AND user_id = ?1
            ORDER BY completed_at DESC
            LIMIT ?2
          `,
        )
        .bind(userId, limit);
  const rows = await query.all<{
    completed_at: number;
    email: string;
    id: string;
    result_json: string;
  }>();
  return rows.results.flatMap((row) => {
    const result = safeParse<EmailReconResult | null>(row.result_json, null);
    if (!result) return [];
    return [
      {
        breachCount: result.breaches.length,
        checkedAt:
          result.checkedAt ?? new Date(row.completed_at).toISOString(),
        email: row.email,
        exposureLevel: result.exposure.exposureLevel,
        exposureScore: result.exposure.overallExposureScore,
        pasteCount: result.pastes.length,
        scanId: row.id,
        warningCount: result.warnings.length,
      },
    ];
  });
}

export function emailReconReadyStages(
  session: EmailReconScanSession,
): EmailReconStageId[] {
  if (session.status !== "running") return [];
  const completed = new Set(session.completedStages);
  return EMAIL_RECON_STAGE_IDS.filter(
    (stage) =>
      !completed.has(stage) &&
      dependenciesForEmailStage(stage).every((dep) => completed.has(dep)),
  );
}

export function emailReconProgress(
  completedStages: readonly EmailReconStageId[],
): number {
  return Math.round(
    (completedStages.length / EMAIL_RECON_STAGE_IDS.length) * 100,
  );
}

export function dependenciesForEmailStage(
  stage: EmailReconStageId,
): readonly EmailReconStageId[] {
  if (stage === "email-foundation") return [];
  if (stage === "email-synthesis") {
    return [
      "email-breach",
      "email-paste",
      "email-gravatar",
      "email-account-enum",
      "email-google-profile",
    ];
  }
  return ["email-foundation"];
}

function fromRow(
  row: ScanRow,
  normalizedStageRows: StageRow[],
): EmailReconScanSession {
  const stageResults: Partial<
    Record<EmailReconStageId, EmailReconStageResult>
  > = {};

  const result = row.result_json
    ? safeParse<EmailReconResult | null>(row.result_json, null)
    : null;

  for (const stageRow of normalizedStageRows) {
    if (!isEmailReconStageId(stageRow.stage)) continue;
    const stageResult = safeParse<EmailReconStageResult | null>(
      stageRow.result_json,
      null,
    );
    if (
      stageResult?.stage === stageRow.stage &&
      stageResult.email === row.email
    ) {
      stageResults[stageRow.stage] = stageResult;
    }
  }

  if (result && normalizedStageRows.length === 0) {
    for (const stage of result.coverage.completedStages) {
      stageResults[stage] = {
        email: row.email,
        stage,
        warnings: [],
      };
    }
  }

  return {
    apiKeyId: row.api_key_id,
    completedStages: EMAIL_RECON_STAGE_IDS.filter((s) =>
      Boolean(stageResults[s]),
    ),
    email: row.email,
    id: row.id,
    requestedVia: row.requested_via === "api" ? "api" : "web",
    result,
    stageResults,
    startedAt: row.started_at,
    status: row.status,
    updatedAt: row.updated_at,
    userId: row.user_id,
  };
}

function isEmailReconStageId(value: string): value is EmailReconStageId {
  return EMAIL_RECON_STAGE_IDS.some((stage) => stage === value);
}

function safeParse<T>(value: string | null, fallback: T): T {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}
