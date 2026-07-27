import type { EmailReconResult } from "./types";

const EMAIL_CSV_COLUMNS = [
  "email",
  "section",
  "name",
  "value",
  "status",
  "source",
  "checked_at",
  "metadata",
] as const;

type EmailCsvColumn = (typeof EMAIL_CSV_COLUMNS)[number];
type EmailCsvRow = Record<EmailCsvColumn, string>;

export function createEmailReconJsonExport(
  result: EmailReconResult,
  exportedAt = new Date().toISOString(),
) {
  return {
    exportVersion: 1,
    exportedAt,
    record: result,
    source: "SenderStack public email exposure intelligence",
  };
}

export function emailReconToCsv(result: EmailReconResult): string {
  const rows: EmailCsvRow[] = [];
  const add = (row: Partial<EmailCsvRow>) => {
    rows.push({
      checked_at: result.checkedAt,
      email: result.checkedEmail,
      metadata: "",
      name: "",
      section: "",
      source: "",
      status: "",
      value: "",
      ...row,
    });
  };

  add({
    metadata: json({
      providerType: result.providerType,
      schemaVersion: result.schemaVersion,
    }),
    name: "Exposure assessment",
    section: "summary",
    status: result.exposure.exposureLevel,
    value: String(result.exposure.overallExposureScore),
  });

  for (const finding of result.exposure.keyFindings) {
    add({ name: "Key finding", section: "summary", value: finding });
  }
  for (const action of result.exposure.recommendedActions) {
    add({ name: "Recommended action", section: "actions", value: action });
  }
  for (const stage of result.coverage.stageCoverage ?? []) {
    add({
      metadata: json({
        recordsFound: stage.recordsFound,
        servicesProbed: stage.servicesProbed,
        sourcesQueried: stage.sourcesQueried,
      }),
      name: stage.stage,
      section: "coverage",
      status: stage.status,
      value: stage.note ?? "",
    });
  }
  for (const breach of result.breaches) {
    add({
      metadata: json({
        dataClasses: breach.dataClasses,
        description: breach.description,
        verified: breach.verified,
      }),
      name: breach.breachName,
      section: "breaches",
      source: breach.source,
      status: breach.verified ? "verified" : "unverified",
      value: breach.breachDate ?? "",
    });
  }
  for (const paste of result.pastes) {
    add({
      metadata: json({
        excerpt: paste.excerpt,
        title: paste.title,
        url: paste.url,
      }),
      name: paste.title ?? "Paste exposure",
      section: "pastes",
      source: paste.source,
      value: paste.date ?? "",
    });
  }
  for (const account of result.accountExistence) {
    add({
      metadata: json({
        checkedAt: account.checkedAt,
        evidence: account.evidence,
        recoveryEmail: account.partiallyObfuscatedRecoveryEmail,
        recoveryPhone: account.partiallyObfuscatedRecoveryPhone,
      }),
      name: account.serviceName,
      section: "accounts",
      source: account.detectionMethod,
      status: account.exists ? "observed" : "not observed",
      value: account.serviceDomain,
    });
  }
  if (result.googleProfile) {
    add({
      metadata: json(result.googleProfile),
      name: "Google profile",
      section: "profiles",
      source: "google profile backend",
      status: result.googleProfile.accountType,
      value:
        result.googleProfile.displayName ??
        result.googleProfile.workspaceDomain ??
        "",
    });
  }
  if (result.gravatar) {
    add({
      metadata: json(result.gravatar),
      name: "Gravatar",
      section: "profiles",
      source: "gravatar",
      status: "observed",
      value: result.gravatar.displayName ?? result.gravatar.avatarUrl,
    });
  }
  for (const warning of result.warnings) {
    add({
      name: "Coverage note",
      section: "warnings",
      source: "scanner",
      value: warning,
    });
  }

  return [
    EMAIL_CSV_COLUMNS.map(csvCell).join(","),
    ...rows.map((row) =>
      EMAIL_CSV_COLUMNS.map((column) => csvCell(row[column])).join(","),
    ),
  ].join("\n");
}

function csvCell(value: string): string {
  return `"${value.replaceAll('"', '""')}"`;
}

function json(value: unknown): string {
  return JSON.stringify(value);
}
