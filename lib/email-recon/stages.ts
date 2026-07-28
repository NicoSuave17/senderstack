import { DnsClient } from "@/lib/recon/dns";
import { runtimeValue } from "@/lib/auth/runtime";
import type { EmailReconContext } from "./context";
import { createEmailReconContext } from "./context";
import { lookupBreaches } from "./breach";
import { lookupGravatar } from "./gravatar";
import { lookupPastes } from "./paste";
import { buildGoogleProfileStageResult } from "./google-profile";
import { synthesizeExposure } from "./synthesis";
import { normalizeEmail } from "./validate";
import {
  EMAIL_RECON_STAGE_IDS,
  type AccountExistenceFinding,
  type BreachRecord,
  type EmailReconResult,
  type EmailReconStageCoverage,
  type EmailReconStageId,
  type EmailReconStageResult,
  type GoogleAccountProfile,
  type GravatarProfile,
  type PasteRecord,
} from "./types";

export type EmailReconStageOptions = {
  fetcher?: typeof fetch;
  resolveAddresses?: (hostname: string) => Promise<string[]>;
  dnsClient?: DnsClient;
};

export async function runEmailReconStage(
  stage: EmailReconStageId,
  email: string,
  options: EmailReconStageOptions = {},
): Promise<EmailReconStageResult> {
  const context = createEmailReconContext({
    fetcher: options.fetcher,
    resolveAddresses: options.resolveAddresses,
  });

  switch (stage) {
    case "email-foundation":
      return runFoundationStage(email, context, options);
    case "email-breach":
      return runBreachStage(email, context);
    case "email-paste":
      return runPasteStage(email, context);
    case "email-gravatar":
      return runGravatarStage(email, context, options);
    case "email-account-enum":
      return runAccountEnumStage(email);
    case "email-google-profile":
      return runGoogleProfileStage(email);
    case "email-synthesis":
      return runSynthesisStage(email, context);
    default:
      return {
        email,
        stage,
        warnings: [`Unknown stage: ${stage}`],
      };
  }
}

async function runFoundationStage(
  email: string,
  context: EmailReconContext,
  options: EmailReconStageOptions,
): Promise<EmailReconStageResult> {
  const dnsClient = options.dnsClient ?? context.client;
  try {
    const normalization = await normalizeEmail(email, dnsClient);
    return {
      coverage: stageCoverage(
        "email-foundation",
        context.warnings.size > 0 ? "partial" : "complete",
        0,
        0,
        0,
        firstWarning(context.warnings),
      ),
      email: normalization.email,
      stage: "email-foundation",
      warnings: [...context.warnings],
    };
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown validation error";
    return {
      coverage: stageCoverage(
        "email-foundation",
        "unavailable",
        0,
        0,
        0,
        message,
      ),
      email,
      stage: "email-foundation",
      warnings: [`Foundation failed: ${message}`],
    };
  }
}

async function runBreachStage(
  email: string,
  context: EmailReconContext,
): Promise<EmailReconStageResult> {
  const result = await lookupBreaches(email, context);
  return {
    coverage: stageCoverage(
      "email-breach",
      context.warnings.size > 0 ? "partial" : "complete",
      result.breaches.length + result.pastes.length,
      result.sourcesQueried,
      0,
      firstWarning(context.warnings),
    ),
    email,
    stage: "email-breach",
    breaches: result.breaches,
    pastes: result.pastes,
    warnings: [...context.warnings],
  };
}

async function runPasteStage(
  email: string,
  context: EmailReconContext,
): Promise<EmailReconStageResult> {
  const intelxKey = runtimeValue("INTELX_KEY") ?? undefined;
  const result = await lookupPastes(email, context, intelxKey);
  return {
    coverage: stageCoverage(
      "email-paste",
      intelxKey
        ? context.warnings.size > 0
          ? "partial"
          : "complete"
        : "not-configured",
      result.pastes.length,
      result.sourcesQueried,
      0,
      firstWarning(context.warnings),
    ),
    email,
    stage: "email-paste",
    pastes: result.pastes,
    warnings: [...context.warnings],
  };
}

async function runGravatarStage(
  email: string,
  context: EmailReconContext,
  options: EmailReconStageOptions,
): Promise<EmailReconStageResult> {
  const dnsClient = options.dnsClient ?? context.client;
  const normalization = await normalizeEmail(email, dnsClient);
  const gravatar = await lookupGravatar(normalization.gravatarMd5, context);
  return {
    coverage: stageCoverage(
      "email-gravatar",
      context.warnings.size > 0 ? "partial" : "complete",
      gravatar ? 1 : 0,
      1,
      0,
      firstWarning(context.warnings),
    ),
    email: normalization.email,
    stage: "email-gravatar",
    gravatar,
    warnings: [...context.warnings],
  };
}

async function runAccountEnumStage(
  email: string,
): Promise<EmailReconStageResult> {
  const backendUrl = runtimeValue("EMAIL_RECON_BACKEND_URL");
  const backendToken = runtimeValue("BACKEND_AUTH_TOKEN");

  if (!backendUrl || !backendToken) {
    return {
      coverage: stageCoverage(
        "email-account-enum",
        "not-configured",
        0,
        0,
        0,
        "The optional account-enumeration backend is not configured.",
      ),
      email,
      stage: "email-account-enum",
      accountExistence: [],
      warnings: [
        "Account enumeration backend not configured. Set EMAIL_RECON_BACKEND_URL and BACKEND_AUTH_TOKEN to enable.",
      ],
    };
  }

  try {
    const response = await fetch(`${backendUrl}/email-enum`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${backendToken}`,
      },
      body: JSON.stringify({ email }),
      signal: AbortSignal.timeout(30_000),
    });

    if (!response.ok) {
      return {
        coverage: stageCoverage(
          "email-account-enum",
          "unavailable",
          0,
          1,
          0,
          `Backend returned HTTP ${response.status}.`,
        ),
        email,
        stage: "email-account-enum",
        accountExistence: [],
        warnings: [`Account enum backend returned HTTP ${response.status}.`],
      };
    }

    const data = (await response.json()) as {
      findings?: AccountExistenceFinding[];
      servicesProbed?: number;
    };
    const findings = data.findings ?? [];
    return {
      coverage: stageCoverage(
        "email-account-enum",
        "complete",
        findings.length,
        1,
        data.servicesProbed ?? findings.length,
        null,
      ),
      email,
      stage: "email-account-enum",
      accountExistence: findings,
      warnings: [],
    };
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown backend error";
    return {
      coverage: stageCoverage(
        "email-account-enum",
        "unavailable",
        0,
        1,
        0,
        message,
      ),
      email,
      stage: "email-account-enum",
      accountExistence: [],
      warnings: [`Account enum backend unavailable: ${message}`],
    };
  }
}

async function runGoogleProfileStage(
  email: string,
): Promise<EmailReconStageResult> {
  const backendUrl = runtimeValue("EMAIL_RECON_BACKEND_URL");
  const backendToken = runtimeValue("BACKEND_AUTH_TOKEN");

  if (!backendUrl || !backendToken) {
    return {
      coverage: stageCoverage(
        "email-google-profile",
        "not-configured",
        0,
        0,
        0,
        "The optional Google-profile backend is not configured.",
      ),
      email,
      stage: "email-google-profile",
      googleProfile: null,
      warnings: [
        "Google profile backend not configured. Set EMAIL_RECON_BACKEND_URL and BACKEND_AUTH_TOKEN to enable.",
      ],
    };
  }

  try {
    const response = await fetch(`${backendUrl}/google-profile`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${backendToken}`,
      },
      body: JSON.stringify({ email }),
      signal: AbortSignal.timeout(60_000),
    });

    if (!response.ok) {
      const body = await safeJson(response);
      return {
        coverage: stageCoverage(
          "email-google-profile",
          "unavailable",
          0,
          1,
          0,
          readBridgeMessage(body) ?? `Backend returned HTTP ${response.status}.`,
        ),
        email,
        stage: "email-google-profile",
        googleProfile: null,
        warnings: [
          readBridgeMessage(body) ??
            `Google profile backend returned HTTP ${response.status}.`,
        ],
      };
    }

    const data = (await response.json()) as {
      status?: "error" | "found" | "not-found";
      checkedAt?: string;
      profile?: GoogleAccountProfile | null;
      source?: string;
      warnings?: unknown;
    };
    return buildGoogleProfileStageResult(email, data, {
      sourceLabel: "Google profile backend",
    });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Unknown backend error";
    return {
      coverage: stageCoverage(
        "email-google-profile",
        "unavailable",
        0,
        1,
        0,
        message,
      ),
      email,
      stage: "email-google-profile",
      googleProfile: null,
      warnings: [`Google profile backend unavailable: ${message}`],
    };
  }
}

async function safeJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function readBridgeMessage(body: unknown): string | null {
  if (!body || typeof body !== "object") return null;
  const error = Reflect.get(body, "error");
  if (typeof error === "string" && error.trim()) return error;
  const message = Reflect.get(body, "message");
  if (typeof message === "string" && message.trim()) return message;
  return null;
}

async function runSynthesisStage(
  email: string,
  context: EmailReconContext,
): Promise<EmailReconStageResult> {
  return {
    coverage: stageCoverage(
      "email-synthesis",
      context.warnings.size > 0 ? "partial" : "complete",
      1,
      0,
      0,
      firstWarning(context.warnings),
    ),
    email,
    stage: "email-synthesis",
    warnings: [...context.warnings],
  };
}

export function assembleEmailReconResult(
  email: string,
  stageResults: Partial<Record<EmailReconStageId, EmailReconStageResult>>,
  providerType: string,
  emailDomain: string,
  gravatarMd5: string,
): EmailReconResult {
  const breaches: BreachRecord[] = [];
  const pastes: PasteRecord[] = [];
  const accountExistence: AccountExistenceFinding[] = [];
  let googleProfile: GoogleAccountProfile | null = null;
  let gravatar: GravatarProfile | null = null;
  const warnings: string[] = [];

  for (const stage of EMAIL_RECON_STAGE_IDS) {
    const result = stageResults[stage];
    if (!result) continue;
    if (result.breaches) breaches.push(...result.breaches);
    if (result.pastes) pastes.push(...result.pastes);
    if (result.accountExistence)
      accountExistence.push(...result.accountExistence);
    if (result.googleProfile !== undefined)
      googleProfile = result.googleProfile;
    if (result.gravatar !== undefined) gravatar = result.gravatar;
    warnings.push(...result.warnings);
  }

  const exposure = synthesizeExposure(
    breaches,
    accountExistence,
    googleProfile,
    pastes,
    gravatar,
  );

  const completedStages = EMAIL_RECON_STAGE_IDS.filter((stage) =>
    Boolean(stageResults[stage]),
  );
  const stageCoverage = completedStages.map(
    (stage) =>
      stageResults[stage]?.coverage ??
      ({
        note: "This result predates itemized source coverage.",
        recordsFound: 0,
        servicesProbed: 0,
        sourcesQueried: 0,
        stage,
        status: "partial",
      } as const),
  );

  return {
    checkedEmail: email,
    checkedAt: new Date().toISOString(),
    providerType: providerType as EmailReconResult["providerType"],
    emailDomain,
    gravatarMd5,
    breaches,
    pastes,
    accountExistence,
    googleProfile,
    gravatar,
    exposure,
    coverage: {
      completedStages,
      breachSourcesQueried: stageCoverage
        .filter((item) => item.stage === "email-breach")
        .reduce((sum, item) => sum + item.sourcesQueried, 0),
      pasteSourcesQueried: stageCoverage
        .filter((item) => item.stage === "email-paste")
        .reduce((sum, item) => sum + item.sourcesQueried, 0),
      servicesProbed: stageCoverage.reduce(
        (sum, item) => sum + item.servicesProbed,
        0,
      ),
      stageCoverage,
      googleProfileRetrieved: googleProfile !== null,
      gravatarRetrieved: gravatar !== null,
    },
    warnings,
    schemaVersion: 1,
  };
}

function stageCoverage(
  stage: EmailReconStageId,
  status: EmailReconStageCoverage["status"],
  recordsFound: number,
  sourcesQueried: number,
  servicesProbed: number,
  note: string | null,
): NonNullable<EmailReconStageResult["coverage"]> {
  return {
    note,
    recordsFound,
    servicesProbed,
    sourcesQueried,
    stage,
    status,
  };
}

function firstWarning(warnings: Set<string>): string | null {
  return warnings.values().next().value ?? null;
}
