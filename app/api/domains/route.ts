import {
  DomainInputError,
  normalizeDomainScanInput,
} from "@/lib/domain";
import {
  listInventory,
  saveReconResult,
  type DomainInventoryItem,
} from "@/lib/inventory";
import {
  canReviewLearning,
  requireWebAccess,
  webAccessError,
} from "@/lib/auth/web";
import { AuthenticationError } from "@/lib/auth/session";
import {
  claimReconFinalization,
  getReconScan,
  releaseReconFinalization,
  saveReconStage,
  scanReadyStages,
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
import { runtimeValue } from "@/lib/auth/runtime";
import {
  consumeSpiderDailyQuota,
  DEFAULT_SPIDER_DAILY_USER_LIMIT,
} from "@/lib/spider/quota";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 2_048;

export async function GET(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request);
    return Response.json(
      await listInventory(
        access.user?.id ?? null,
        canReviewLearning(access),
      ),
      {
      headers: { "cache-control": "no-store" },
      },
    );
  } catch (error) {
    if (error instanceof AuthenticationError) {
      return webAccessError(error);
    }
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
  try {
    const access = await requireWebAccess(request, { mutation: true });
    return runScanStageRequest(
      request,
      {
        apiKeyId: null,
        requestedVia: "web",
        userId: access.user?.id ?? null,
      },
      { allowAnyExistingScan: access.localDevelopment },
    );
  } catch (error) {
    return webAccessError(error);
  }
}

export async function runScanStageRequest(
  request: Request,
  attribution: {
    apiKeyId: string | null;
    requestedVia: "api" | "web";
    userId: string | null;
  },
  options: { allowAnyExistingScan?: boolean } = {},
): Promise<Response> {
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

    const domain = normalizeDomainScanInput(payload.domain);
    let session: ReconScanSession;
    if (payload.scanId === undefined) {
      if (payload.stage !== undefined && payload.stage !== "foundation") {
        return Response.json(
          { error: "A new scan must begin with the foundation stage." },
          { status: 409 },
        );
      }
      session = await startReconScan(domain, attribution);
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
      if (
        !options.allowAnyExistingScan &&
        existing.userId !== attribution.userId
      ) {
        return Response.json(
          { error: "This scan session does not exist." },
          { status: 404 },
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

    if (session.status === "finalizing") {
      return Response.json(
        scanResponse(session, null, null, null),
        { headers: { "cache-control": "no-store" } },
      );
    }

    if (session.completedStages.length === RECON_STAGE_IDS.length) {
      const finalized = await finalizeScan(session);
      return Response.json(
        scanResponse(
          finalized.session,
          finalized.saved,
          null,
          finalized.resolution,
        ),
        { headers: { "cache-control": "no-store" } },
      );
    }

    const readyStages = scanReadyStages(session);
    const requestedStage =
      payload.stage === undefined
        ? readyStages[0]
        : validateStage(payload.stage);
    if (!requestedStage) {
      return Response.json(
        { error: "No scan stage is currently ready to run." },
        { status: 409 },
      );
    }
    if (session.stageResults[requestedStage]) {
      return Response.json(
        scanResponse(session, null, requestedStage, null),
        { headers: { "cache-control": "no-store" } },
      );
    }
    if (!readyStages.includes(requestedStage)) {
      return Response.json(
        {
          error:
            `Stage ${requestedStage} is not ready. ` +
            `Ready stages: ${readyStages.join(", ") || "none"}.`,
        },
        { status: 409 },
      );
    }

    const stageStartedAt = Date.now();
    const stageResult = await runReconStage(domain, requestedStage, {
      initialDnsResults: session.stageResults.foundation?.foundation,
      priorStageResults: session.stageResults,
      spiderAllowed:
        Boolean(session.userId) || Boolean(options.allowAnyExistingScan),
      spiderApiKey: runtimeValue("SPIDER_API_KEY"),
      spiderDailyLimit: configuredSpiderDailyLimit(),
      spiderPrincipalId:
        session.userId ??
        (options.allowAnyExistingScan ? "local-development" : null),
      spiderQuotaConsumer: consumeSpiderDailyQuota,
    });
    if (requestedStage === "learning") {
      stageResult.technologies = mergeTechnologies(
        stageResult.technologies,
        await applyApprovedFingerprints(
          stageResult.intelligence?.unknownFingerprints ?? [],
        ),
      );
    }
    session = await saveReconStage(
      session.id,
      stageResult,
      Date.now() - stageStartedAt,
    );

    let saved: DomainInventoryItem | null = null;
    let resolution: ReconScanSession["result"] = null;
    if (session.completedStages.length === RECON_STAGE_IDS.length) {
      const finalized = await finalizeScan(session);
      session = finalized.session;
      saved = finalized.saved;
      resolution = finalized.resolution;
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

function configuredSpiderDailyLimit(): number {
  const value = runtimeValue("SPIDER_DAILY_USER_LIMIT");
  if (!value) return DEFAULT_SPIDER_DAILY_USER_LIMIT;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 && parsed <= 1_000
    ? parsed
    : DEFAULT_SPIDER_DAILY_USER_LIMIT;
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
  const readyStages = scanReadyStages(session);
  return {
    complete: session.status === "complete",
    completedStages: session.completedStages,
    domain,
    nextStage: readyStages[0] ?? null,
    progress: Math.round((completed / RECON_STAGE_IDS.length) * 100),
    readyStages,
    resolution,
    scanId: session.id,
    stage,
    status: session.status,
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

async function finalizeScan(session: ReconScanSession): Promise<{
  resolution: ReconScanSession["result"];
  saved: DomainInventoryItem | null;
  session: ReconScanSession;
}> {
  const claimed = await claimReconFinalization(session.id);
  if (!claimed) {
    const latest = await getReconScan(session.id);
    if (!latest) throw new Error("This scan session no longer exists.");
    return {
      resolution: latest.result,
      saved:
        latest.status === "complete"
          ? await findSavedDomain(latest.domain)
          : null,
      session: latest,
    };
  }

  try {
    const resolution = assembleReconResult(
      session.domain,
      session.stageResults,
    );
    const saved = await saveReconResult(
      resolution,
      Date.now() - session.startedAt,
      session.id,
    );
    return {
      resolution,
      saved,
      session: completedSession(session, resolution),
    };
  } catch (error) {
    await releaseReconFinalization(session.id);
    throw error;
  }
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
