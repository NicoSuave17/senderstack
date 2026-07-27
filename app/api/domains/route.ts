import { DomainInputError, normalizeDomainInput } from "@/lib/domain";
import {
  listInventory,
  saveReconResult,
  type DomainInventoryItem,
} from "@/lib/inventory";
import {
  getReconScan,
  saveReconStage,
  startReconScan,
} from "@/lib/recon/session";
import {
  assembleReconResult,
  runReconStage,
} from "@/lib/recon/stages";
import { applyApprovedFingerprints } from "@/lib/learning";
import { mergeTechnologies } from "@/lib/recon/catalog";
import {
  RECON_STAGE_IDS,
  type ReconScanSession,
  type ReconStageId,
} from "@/lib/recon/types";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 2_048;

export async function GET(): Promise<Response> {
  try {
    return Response.json(await listInventory(), {
      headers: { "cache-control": "no-store" },
    });
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "inventory_read_failed",
        message: errorMessage(error),
      }),
    );
    return Response.json(
      { error: "The saved domain inventory is temporarily unavailable." },
      { status: 500 },
    );
  }
}

export async function POST(request: Request): Promise<Response> {
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > MAX_BODY_BYTES) {
    return Response.json({ error: "Request body is too large." }, { status: 413 });
  }

  try {
    const bodyText = await request.text();
    if (bodyText.length > MAX_BODY_BYTES) {
      return Response.json({ error: "Request body is too large." }, { status: 413 });
    }

    const payload = JSON.parse(bodyText) as {
      domain?: unknown;
      scanId?: unknown;
      stage?: unknown;
    };
    if (typeof payload.domain !== "string") {
      return Response.json({ error: "domain is required." }, { status: 400 });
    }

    const domain = normalizeDomainInput(payload.domain);
    let session: ReconScanSession;
    if (payload.scanId === undefined) {
      if (payload.stage !== undefined && payload.stage !== "foundation") {
        return Response.json(
          { error: "A new scan must begin with the foundation stage." },
          { status: 409 },
        );
      }
      session = await startReconScan(domain);
    } else {
      if (typeof payload.scanId !== "string") {
        return Response.json({ error: "scanId must be a string." }, { status: 400 });
      }
      const existing = await getReconScan(payload.scanId);
      if (!existing) {
        return Response.json(
          { error: "This scan session expired. Start a new scan." },
          { status: 410 },
        );
      }
      if (existing.domain !== domain) {
        return Response.json(
          { error: "This scan session belongs to a different domain." },
          { status: 409 },
        );
      }
      session = existing;
    }

    if (session.status === "complete" && session.result) {
      const saved = await findSavedDomain(domain);
      return Response.json(
        scanResponse(session, saved, null, session.result),
        { headers: { "cache-control": "no-store" } },
      );
    }

    if (session.completedStages.length === RECON_STAGE_IDS.length) {
      const resolution = assembleReconResult(domain, session.stageResults);
      const saved = await saveReconResult(
        resolution,
        Date.now() - session.startedAt,
        session.id,
      );
      session = completedSession(session, resolution);
      return Response.json(
        scanResponse(session, saved, null, resolution),
        { headers: { "cache-control": "no-store" } },
      );
    }

    const nextStage = RECON_STAGE_IDS[session.completedStages.length];
    const requestedStage =
      payload.stage === undefined ? nextStage : validateStage(payload.stage);
    if (requestedStage !== nextStage) {
      if (session.stageResults[requestedStage]) {
        return Response.json(
          scanResponse(session, null, requestedStage, null),
          { headers: { "cache-control": "no-store" } },
        );
      }
      return Response.json(
        { error: `The next required scan stage is ${nextStage}.` },
        { status: 409 },
      );
    }

    const stageResult = await runReconStage(domain, requestedStage, {
      initialDnsResults: session.stageResults.foundation?.foundation,
      priorStageResults: session.stageResults,
    });
    if (requestedStage === "learning") {
      stageResult.technologies = mergeTechnologies(
        stageResult.technologies,
        await applyApprovedFingerprints(
          stageResult.intelligence?.unknownFingerprints ?? [],
        ),
      );
    }
    session = await saveReconStage(session.id, stageResult);

    let saved: DomainInventoryItem | null = null;
    let resolution = null;
    if (session.completedStages.length === RECON_STAGE_IDS.length) {
      resolution = assembleReconResult(domain, session.stageResults);
      saved = await saveReconResult(
        resolution,
        Date.now() - session.startedAt,
        session.id,
      );
      session = completedSession(session, resolution);
    }

    console.log(
      JSON.stringify({
        domain,
        event: "domain_recon_stage_completed",
        scanId: session.id,
        stage: requestedStage,
        technologyCount: resolution?.technologies.length ?? null,
        status: resolution?.status ?? "running",
      }),
    );

    return Response.json(
      scanResponse(
        session,
        saved,
        requestedStage,
        resolution,
      ),
      { headers: { "cache-control": "no-store" } },
    );
  } catch (error) {
    const isInputError =
      error instanceof DomainInputError || error instanceof SyntaxError;
    if (!isInputError) {
      console.error(
        JSON.stringify({
          event: "domain_recon_failed",
          message: errorMessage(error),
          stack: error instanceof Error ? error.stack : null,
        }),
      );
    }

    return Response.json(
      {
        error: isInputError
          ? error instanceof DomainInputError
            ? error.message
            : "Send a valid JSON request."
          : "The domain intelligence scan could not be completed.",
      },
      { status: isInputError ? 400 : 500 },
    );
  }
}

function completedSession(
  session: ReconScanSession,
  result: NonNullable<ReconScanSession["result"]>,
): ReconScanSession {
  return {
    ...session,
    completedStages: [...RECON_STAGE_IDS],
    result,
    status: "complete",
    updatedAt: Date.now(),
  };
}

function scanResponse(
  session: ReconScanSession,
  domain: DomainInventoryItem | null,
  stage: ReconStageId | null,
  resolution: ReconScanSession["result"],
) {
  const completed = session.completedStages.length;
  return {
    complete: session.status === "complete",
    domain,
    nextStage: RECON_STAGE_IDS[completed] ?? null,
    progress: Math.round((completed / RECON_STAGE_IDS.length) * 100),
    resolution,
    scanId: session.id,
    stage,
    stageSummary: stage
      ? {
          lookupCount: session.stageResults[stage]?.lookupCount ?? 0,
          technologyCount:
            session.stageResults[stage]?.technologies.length ?? 0,
          warningCount: session.stageResults[stage]?.warnings.length ?? 0,
        }
      : null,
  };
}

function validateStage(value: unknown): ReconStageId {
  if (
    typeof value !== "string" ||
    !RECON_STAGE_IDS.includes(value as ReconStageId)
  ) {
    throw new DomainInputError("stage is not a recognized scan stage.");
  }
  return value as ReconStageId;
}

async function findSavedDomain(
  domain: string,
): Promise<DomainInventoryItem | null> {
  const inventory = await listInventory();
  return inventory.domains.find((item) => item.name === domain) ?? null;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown error";
}
