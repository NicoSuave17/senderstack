import { ensureSchema, getD1 } from "@/db";
import { stageHistoryStatements } from "@/lib/history";
import { dependenciesForStage, readyReconStages } from "./plan";
import {
  RECON_STAGE_IDS,
  type ReconResult,
  type ReconScanSession,
  type ReconStageId,
  type ReconStageResult,
} from "./types";

const SESSION_TTL_MS = 24 * 60 * 60 * 1_000;

type ScanRow = {
  api_key_id: string | null;
  domain: string;
  id: string;
  requested_via: string;
  result_json: string | null;
  stage_results_json: string;
  started_at: number;
  status: ReconScanSession["status"];
  updated_at: number;
  user_id: string | null;
};

type StageRow = {
  result_json: string;
  stage: string;
};

export async function startReconScan(
  domain: string,
  attribution: {
    apiKeyId?: string | null;
    requestedVia?: "api" | "web";
    userId?: string | null;
  } = {},
): Promise<ReconScanSession> {
  await ensureSchema();
  const d1 = getD1();
  const now = Date.now();
  const session: ReconScanSession = {
    completedStages: [],
    apiKeyId: attribution.apiKeyId ?? null,
    domain,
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
          DELETE FROM recon_scan_stages
          WHERE scan_id IN (
            SELECT id
            FROM recon_scans
            WHERE updated_at < ?1
          )
        `,
      )
      .bind(now - SESSION_TTL_MS),
    d1
      .prepare(
        `
          DELETE FROM recon_scans
          WHERE updated_at < ?1
        `,
      )
      .bind(now - SESSION_TTL_MS),
    d1
      .prepare(
        `
          INSERT INTO recon_scans (
            id, domain, status, stage_results_json, result_json,
            user_id, api_key_id, requested_via, started_at, updated_at
          )
          VALUES (?1, ?2, 'running', '{}', NULL, ?3, ?4, ?5, ?6, ?6)
        `,
      )
      .bind(
        session.id,
        domain,
        session.userId,
        session.apiKeyId,
        session.requestedVia,
        now,
      ),
  ]);

  return session;
}

export async function getReconScan(id: string): Promise<ReconScanSession | null> {
  await ensureSchema();
  const d1 = getD1();
  const row = await d1
    .prepare(
      `
        SELECT
          id, domain, status, stage_results_json, result_json,
          user_id, api_key_id, requested_via,
          started_at, updated_at
        FROM recon_scans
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
        FROM recon_scan_stages
        WHERE scan_id = ?1
        ORDER BY completed_at ASC
      `,
    )
    .bind(id)
    .all<StageRow>();
  return fromRow(row, stageRows.results);
}

export async function saveReconStage(
  scanId: string,
  stageResult: ReconStageResult,
  durationMs = 0,
): Promise<ReconScanSession> {
  const session = await getReconScan(scanId);
  if (!session) throw new Error("This scan session no longer exists.");
  if (session.domain !== stageResult.domain) {
    throw new Error("The scan session belongs to a different domain.");
  }
  if (session.status !== "running") return session;

  if (session.stageResults[stageResult.stage]) return session;
  const missingDependencies = dependenciesForStage(stageResult.stage).filter(
    (stage) => !session.stageResults[stage],
  );
  if (missingDependencies.length > 0) {
    throw new Error(
      `Scan stage ${stageResult.stage} is waiting for: ${missingDependencies.join(", ")}.`,
    );
  }

  const now = Date.now();
  const d1 = getD1();
  const historyStatements = await stageHistoryStatements(
    d1,
    stageResult,
    now,
  );
  await d1.batch([
    d1
      .prepare(
        `
          INSERT INTO recon_scan_stages (
            scan_id, stage, result_json, duration_ms, completed_at
          )
          VALUES (?1, ?2, ?3, ?4, ?5)
          ON CONFLICT(scan_id, stage) DO NOTHING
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
        UPDATE recon_scans
        SET updated_at = ?1
        WHERE id = ?2 AND status = 'running'
      `).bind(now, scanId),
    ...historyStatements,
  ]);

  const updated = await getReconScan(scanId);
  if (!updated) throw new Error("This scan session no longer exists.");
  return updated;
}

export async function claimReconFinalization(
  scanId: string,
): Promise<boolean> {
  await ensureSchema();
  const result = await getD1()
    .prepare(
      `
        UPDATE recon_scans
        SET status = 'finalizing', updated_at = ?1
        WHERE
          id = ?2
          AND status = 'running'
          AND (
            (
              SELECT COUNT(*)
              FROM recon_scan_stages
              WHERE scan_id = ?2
            ) = ?3
            OR (
              json_valid(stage_results_json)
              AND (
                SELECT COUNT(*)
                FROM json_each(recon_scans.stage_results_json)
              ) = ?3
            )
          )
      `,
    )
    .bind(Date.now(), scanId, RECON_STAGE_IDS.length)
    .run();
  return result.meta.changes === 1;
}

export async function releaseReconFinalization(scanId: string): Promise<void> {
  await ensureSchema();
  await getD1()
    .prepare(
      `
        UPDATE recon_scans
        SET status = 'running', updated_at = ?1
        WHERE id = ?2 AND status = 'finalizing'
      `,
    )
    .bind(Date.now(), scanId)
    .run();
}

export async function assignReconScanOwner(
  scanId: string,
  owner: { apiKeyId: string; userId: string },
): Promise<boolean> {
  await ensureSchema();
  const result = await getD1()
    .prepare(
      `
        UPDATE recon_scans
        SET
          user_id = ?1,
          api_key_id = ?2,
          requested_via = 'api',
          updated_at = ?3
        WHERE
          id = ?4
          AND (user_id IS NULL OR user_id = ?1)
      `,
    )
    .bind(owner.userId, owner.apiKeyId, Date.now(), scanId)
    .run();
  return result.meta.changes === 1;
}

export function scanReadyStages(
  session: ReconScanSession,
): ReconStageId[] {
  return session.status === "running"
    ? readyReconStages(session.completedStages)
    : [];
}

function fromRow(
  row: ScanRow,
  normalizedStageRows: StageRow[],
): ReconScanSession {
  const legacyStageResults = parseJson<
    Partial<Record<ReconStageId, ReconStageResult>>
  >(row.stage_results_json, {});
  const stageResults = { ...legacyStageResults };
  for (const stageRow of normalizedStageRows) {
    if (!isReconStageId(stageRow.stage)) continue;
    const result = parseJson<ReconStageResult | null>(
      stageRow.result_json,
      null,
    );
    if (result?.stage === stageRow.stage) {
      stageResults[stageRow.stage] = result;
    }
  }
  return {
    apiKeyId: row.api_key_id,
    completedStages: completedStages(stageResults),
    domain: row.domain,
    id: row.id,
    requestedVia: row.requested_via === "api" ? "api" : "web",
    result: parseJson<ReconResult | null>(row.result_json, null),
    stageResults,
    startedAt: row.started_at,
    status: row.status,
    updatedAt: row.updated_at,
    userId: row.user_id,
  };
}

function isReconStageId(value: string): value is ReconStageId {
  return RECON_STAGE_IDS.some((stage) => stage === value);
}

function completedStages(
  results: Partial<Record<ReconStageId, ReconStageResult>>,
): ReconStageId[] {
  return RECON_STAGE_IDS.filter((stage) => Boolean(results[stage]));
}

function parseJson<T>(value: string | null, fallback: T): T {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}
