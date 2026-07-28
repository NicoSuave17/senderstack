import {
  EmailInputError,
  normalizeEmailInput,
  extractEmailDomain,
  detectProviderType,
  computeGravatarMd5,
} from "@/lib/email-recon/validate";
import {
  startEmailReconScan,
  getEmailReconScan,
  saveEmailReconStage,
  claimEmailReconFinalization,
  releaseEmailReconFinalization,
  completeEmailReconScan,
  emailReconReadyStages,
  emailReconProgress,
  listEmailReconHistory,
} from "@/lib/email-recon/session";
import {
  runEmailReconStage,
  assembleEmailReconResult,
} from "@/lib/email-recon/stages";
import { buildGoogleProfileStageResult } from "@/lib/email-recon/google-profile";
import { DnsClient } from "@/lib/recon/dns";
import { requireWebAccess, webAccessError } from "@/lib/auth/web";
import {
  EMAIL_RECON_STAGE_IDS,
  type EmailReconResult,
  type EmailReconScanSession,
  type EmailReconStageId,
} from "@/lib/email-recon/types";

export const dynamic = "force-dynamic";

const MAX_BODY_BYTES = 32_768;

export async function GET(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request);
    const url = new URL(request.url);
    if (url.searchParams.get("history") === "1") {
      return Response.json(
        {
          history: await listEmailReconHistory(access.user?.id ?? null, {
            includeUnowned: access.localDevelopment,
            limit: 30,
          }),
        },
        { headers: { "cache-control": "no-store" } },
      );
    }
    const scanId = url.searchParams.get("scanId");

    if (!scanId) {
      return Response.json(
        { error: "scanId is required." },
        { status: 400, headers: { "cache-control": "no-store" } },
      );
    }

    const session = await getEmailReconScan(scanId);
    if (!session) {
      return Response.json(
        { error: "This email lookup session expired." },
        { status: 410, headers: { "cache-control": "no-store" } },
      );
    }

    if (!access.localDevelopment && session.userId !== access.user?.id) {
      return Response.json(
        { error: "This email lookup session does not exist." },
        { status: 404, headers: { "cache-control": "no-store" } },
      );
    }

    return Response.json(emailReconResponse(session, null, session.result), {
      headers: { "cache-control": "no-store" },
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AuthenticationError") {
      return webAccessError(error);
    }
    console.error(
      JSON.stringify({
        event: "email_recon_get_failed",
        message: errorMessage(error),
      }),
    );
    return Response.json(
      { error: "The email lookup is temporarily unavailable." },
      { status: 500 },
    );
  }
}

export async function POST(request: Request): Promise<Response> {
  try {
    const access = await requireWebAccess(request, { mutation: true });
    return runEmailReconStageRequest(request, {
      apiKeyId: null,
      requestedVia: "web",
      userId: access.user?.id ?? null,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AuthenticationError") {
      return webAccessError(error);
    }
    console.error(
      JSON.stringify({
        event: "email_recon_post_failed",
        message: errorMessage(error),
      }),
    );
    return Response.json(
      { error: "The email lookup could not be started." },
      { status: 500 },
    );
  }
}

export async function runEmailReconStageRequest(
  request: Request,
  attribution: {
    apiKeyId: string | null;
    requestedVia: "api" | "web";
    userId: string | null;
  },
): Promise<Response> {
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (declaredLength > MAX_BODY_BYTES) {
    return Response.json(
      { error: "Request body is too large." },
      { status: 413 },
    );
  }

  try {
    const bodyText = await request.text();
    if (bodyText.length > MAX_BODY_BYTES) {
      return Response.json(
        { error: "Request body is too large." },
        { status: 413 },
      );
    }

    const payload = JSON.parse(bodyText) as {
      email?: unknown;
      googleProfile?: unknown;
      scanId?: unknown;
      stage?: unknown;
    };
    if (typeof payload.email !== "string") {
      return Response.json({ error: "email is required." }, { status: 400 });
    }

    const email = normalizeEmailInput(payload.email);
    let session: EmailReconScanSession;

    if (payload.scanId === undefined) {
      if (payload.stage !== undefined && payload.stage !== "email-foundation") {
        return Response.json(
          { error: "A new lookup must begin with the email-foundation stage." },
          { status: 409 },
        );
      }
      const dnsClient = new DnsClient({ maxQuestions: 10 });
      const domain = extractEmailDomain(email);
      const providerType = await detectProviderType(domain, dnsClient);
      session = await startEmailReconScan(email, providerType, attribution);
    } else {
      if (typeof payload.scanId !== "string") {
        return Response.json(
          { error: "scanId must be a string." },
          { status: 400 },
        );
      }
      const existing = await getEmailReconScan(payload.scanId);
      if (!existing) {
        return Response.json(
          { error: "This lookup session expired. Start a new lookup." },
          { status: 410 },
        );
      }
      if (existing.userId !== attribution.userId) {
        return Response.json(
          { error: "This lookup session does not exist." },
          { status: 404 },
        );
      }
      if (existing.email !== email) {
        return Response.json(
          { error: "This lookup session belongs to a different email." },
          { status: 409 },
        );
      }
      session = existing;
    }

    if (session.status === "complete" && session.result) {
      return Response.json(emailReconResponse(session, null, session.result), {
        headers: { "cache-control": "no-store" },
      });
    }

    if (session.status === "finalizing") {
      return Response.json(emailReconResponse(session, null, null), {
        headers: { "cache-control": "no-store" },
      });
    }

    if (session.completedStages.length === EMAIL_RECON_STAGE_IDS.length) {
      const finalized = await finalizeEmailRecon(session);
      return Response.json(
        emailReconResponse(finalized.session, null, finalized.result),
        { headers: { "cache-control": "no-store" } },
      );
    }

    const readyStages = emailReconReadyStages(session);
    const requestedStage =
      payload.stage === undefined
        ? readyStages[0]
        : validateEmailStage(payload.stage);
    if (!requestedStage) {
      return Response.json(
        { error: "No lookup stage is currently ready to run." },
        { status: 409 },
      );
    }
    if (session.stageResults[requestedStage]) {
      return Response.json(emailReconResponse(session, requestedStage, null), {
        headers: { "cache-control": "no-store" },
      });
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

    const stageResult =
      requestedStage === "email-google-profile" &&
      payload.googleProfile !== undefined
        ? buildGoogleProfileStageResult(email, payload.googleProfile, {
            sourceLabel: "local GHunt bridge",
          })
        : await runEmailReconStage(requestedStage, email);
    session = await saveEmailReconStage(session.id, stageResult);

    let result: EmailReconResult | null = null;
    if (session.completedStages.length === EMAIL_RECON_STAGE_IDS.length) {
      const finalized = await finalizeEmailRecon(session);
      session = finalized.session;
      result = finalized.result;
    }

    console.log(
      JSON.stringify({
        email,
        event: "email_recon_stage_completed",
        scanId: session.id,
        stage: requestedStage,
        status: result ? "complete" : "running",
      }),
    );

    return Response.json(emailReconResponse(session, requestedStage, result), {
      headers: { "cache-control": "no-store" },
    });
  } catch (error) {
    const isInputError =
      error instanceof EmailInputError || error instanceof SyntaxError;
    if (!isInputError) {
      console.error(
        JSON.stringify({
          event: "email_recon_failed",
          message: errorMessage(error),
          stack: error instanceof Error ? error.stack : null,
        }),
      );
    }

    return Response.json(
      {
        error: isInputError
          ? error instanceof EmailInputError
            ? error.message
            : "Send a valid JSON request."
          : "The email lookup could not be completed.",
      },
      { status: isInputError ? 400 : 500 },
    );
  }
}

async function finalizeEmailRecon(session: EmailReconScanSession): Promise<{
  result: EmailReconResult | null;
  session: EmailReconScanSession;
}> {
  const claimed = await claimEmailReconFinalization(session.id);
  if (!claimed) {
    const latest = await getEmailReconScan(session.id);
    if (!latest) throw new Error("This lookup session no longer exists.");
    return { result: latest.result, session: latest };
  }

  try {
    const dnsClient = new DnsClient({ maxQuestions: 10 });
    const domain = extractEmailDomain(session.email);
    const providerType = await detectProviderType(domain, dnsClient);
    const gravatarMd5 = await computeGravatarMd5(session.email);

    const result = assembleEmailReconResult(
      session.email,
      session.stageResults,
      providerType,
      domain,
      gravatarMd5,
    );

    await completeEmailReconScan(session.id, result);

    return {
      result,
      session: {
        ...session,
        completedStages: [...EMAIL_RECON_STAGE_IDS],
        result,
        status: "complete",
        updatedAt: Date.now(),
      },
    };
  } catch (error) {
    await releaseEmailReconFinalization(session.id);
    throw error;
  }
}

function emailReconResponse(
  session: EmailReconScanSession,
  stage: EmailReconStageId | null,
  result: EmailReconResult | null,
) {
  const readyStages = emailReconReadyStages(session);
  return {
    complete: session.status === "complete",
    completedStages: session.completedStages,
    email: session.email,
    nextStage: readyStages[0] ?? null,
    progress: emailReconProgress(session.completedStages),
    readyStages,
    result,
    scanId: session.id,
    stage,
    status: session.status,
    stageSummary: stage
      ? {
          warningCount: session.stageResults[stage]?.warnings.length ?? 0,
        }
      : null,
  };
}

function validateEmailStage(value: unknown): EmailReconStageId {
  if (
    typeof value !== "string" ||
    !EMAIL_RECON_STAGE_IDS.includes(value as EmailReconStageId)
  ) {
    throw new EmailInputError("stage is not a recognized lookup stage.");
  }
  return value as EmailReconStageId;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown error";
}
