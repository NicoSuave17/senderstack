import { ensureSchema, getD1 } from "@/db";
import { stageHistoryStatements } from "@/lib/history";
import {
  RECON_STAGE_IDS,
  type ReconResult,
  type ReconScanSession,
  type ReconStageId,
  type ReconStageResult,
} from "./types";

const SESSION_TTL_MS = 24 * 60 * 60 * 1_000;

type ScanRow = {
  domain: string;
  id: string;
  result_json: string | null;
  stage_results_json: string;
  started_at: number;
  status: ReconScanSession["status"];
  updated_at: number;
};

export async function startReconScan(
  domain: string,
): Promise<ReconScanSession> {
  await ensureSchema();
  const d1 = getD1();
  const now = Date.now();
  const session: ReconScanSession = {
    completedStages: [],
    domain,
    id: crypto.randomUUID(),
    result: null,
    stageResults: {},
    startedAt: now,
    status: "running",
    updatedAt: now,
  };

  await d1.batch([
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
            started_at, updated_at
          )
          VALUES (?1, ?2, 'running', '{}', NULL, ?3, ?3)
        `,
      )
      .bind(session.id, domain, now),
  ]);

  return session;
}

export async function getReconScan(id: string): Promise<ReconScanSession | null> {
  await ensureSchema();
  const row = await getD1()
    .prepare(
      `
        SELECT
          id, domain, status, stage_results_json, result_json,
          started_at, updated_at
        FROM recon_scans
        WHERE id = ?1
      `,
    )
    .bind(id)
    .first<ScanRow>();
  return row ? fromRow(row) : null;
}

export async function saveReconStage(
  scanId: string,
  stageResult: ReconStageResult,
): Promise<ReconScanSession> {
  const session = await getReconScan(scanId);
  if (!session) throw new Error("This scan session no longer exists.");
  if (session.domain !== stageResult.domain) {
    throw new Error("The scan session belongs to a different domain.");
  }
  if (session.status !== "running") return session;

  const expectedStage = RECON_STAGE_IDS[session.completedStages.length];
  if (stageResult.stage !== expectedStage) {
    if (session.stageResults[stageResult.stage]) return session;
    throw new Error(
      `Expected scan stage ${expectedStage}, received ${stageResult.stage}.`,
    );
  }

  const stageResults = {
    ...session.stageResults,
    [stageResult.stage]: stageResult,
  };
  const now = Date.now();
  const d1 = getD1();
  const historyStatements = await stageHistoryStatements(
    d1,
    stageResult,
    now,
  );
  await d1.batch([
    d1.prepare(`
        UPDATE recon_scans
        SET stage_results_json = ?1, updated_at = ?2
        WHERE id = ?3 AND status = 'running'
      `).bind(JSON.stringify(stageResults), now, scanId),
    ...historyStatements,
  ]);

  return {
    ...session,
    completedStages: completedStages(stageResults),
    stageResults,
    updatedAt: now,
  };
}

function fromRow(row: ScanRow): ReconScanSession {
  const stageResults = parseJson<
    Partial<Record<ReconStageId, ReconStageResult>>
  >(row.stage_results_json, {});
  return {
    completedStages: completedStages(stageResults),
    domain: row.domain,
    id: row.id,
    result: parseJson<ReconResult | null>(row.result_json, null),
    stageResults,
    startedAt: row.started_at,
    status: row.status,
    updatedAt: row.updated_at,
  };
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
