import type {
  GoogleAccountProfile,
  EmailReconStageResult,
  EmailReconStageCoverage,
} from "./types";

export type GoogleProfileBridgeResponse = {
  checkedAt?: string;
  profile?: unknown;
  source?: string;
  status?: "error" | "found" | "not-found";
  warnings?: unknown;
};

export function buildGoogleProfileStageResult(
  email: string,
  payload: GoogleProfileBridgeResponse | null | undefined,
  options: {
    sourceLabel?: string;
  } = {},
): EmailReconStageResult {
  const sourceLabel = options.sourceLabel ?? "GHunt bridge";
  const warnings = normalizeWarnings(payload?.warnings);
  const profile = normalizeGoogleAccountProfile(email, payload?.profile);
  const status = payload?.status ?? (profile ? "found" : "not-found");
  const coverageStatus: EmailReconStageCoverage["status"] =
    status === "error" ? "unavailable" : "complete";
  const note =
    status === "error"
      ? warnings[0] ?? `The ${sourceLabel} could not complete the lookup.`
      : profile
        ? payload?.source
          ? `Google profile source: ${payload.source}.`
          : null
        : `The ${sourceLabel} did not find a public Google profile.`;

  return {
    coverage: {
      note,
      recordsFound: profile ? 1 : 0,
      servicesProbed: 0,
      sourcesQueried: 1,
      stage: "email-google-profile",
      status: coverageStatus,
    },
    email,
    googleProfile: profile,
    stage: "email-google-profile",
    warnings,
  };
}

function normalizeGoogleAccountProfile(
  email: string,
  value: unknown,
): GoogleAccountProfile | null {
  const record = asRecord(value);
  if (!record) return null;

  return {
    email,
    gaiaId: readNullableString(record, "gaiaId"),
    displayName: readNullableString(record, "displayName"),
    profilePhotoUrl: readNullableString(record, "profilePhotoUrl"),
    accountType: readAccountType(readNullableString(record, "accountType")),
    workspaceDomain: readNullableString(record, "workspaceDomain"),
    servicesActivated: uniqueStrings(readStringArray(record, "servicesActivated")),
    youtubeChannelUrl: readNullableString(record, "youtubeChannelUrl"),
    mapsReviewsPublic: readBoolean(record, "mapsReviewsPublic"),
    mapsReviewsCount: readNullableNumber(record, "mapsReviewsCount"),
    calendarPublic: readBoolean(record, "calendarPublic"),
    calendarExposureLevel: readCalendarExposureLevel(
      readNullableString(record, "calendarExposureLevel"),
    ),
    lastProfileEdit: readNullableString(record, "lastProfileEdit"),
    otherUsernames: uniqueStrings(readStringArray(record, "otherUsernames")),
    checkedAt:
      readNullableString(record, "checkedAt") ?? new Date().toISOString(),
  };
}

function normalizeWarnings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return uniqueStrings(
    value.filter((item): item is string => typeof item === "string"),
  );
}

function readAccountType(
  value: string | null,
): GoogleAccountProfile["accountType"] {
  if (value === "consumer" || value === "workspace" || value === "unknown") {
    return value;
  }
  return "unknown";
}

function readCalendarExposureLevel(
  value: string | null,
): GoogleAccountProfile["calendarExposureLevel"] {
  if (value === "full-events" || value === "metadata" || value === "none") {
    return value;
  }
  return "none";
}

function readBoolean(value: JsonShape, key: string): boolean {
  return value[key] === true;
}

function readNullableNumber(
  value: JsonShape,
  key: string,
): number | null {
  const selected = value[key];
  return typeof selected === "number" && Number.isFinite(selected)
    ? selected
    : null;
}

function readStringArray(value: JsonShape, key: string): string[] {
  const selected = value[key];
  return Array.isArray(selected)
    ? selected.filter((item): item is string => typeof item === "string")
    : [];
}

function readNullableString(
  value: JsonShape,
  key: string,
): string | null {
  const selected = value[key];
  return typeof selected === "string" && selected.trim().length > 0
    ? selected
    : null;
}

function uniqueStrings(values: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    const trimmed = value.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
  }
  return result;
}

function asRecord(value: unknown): JsonShape | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  return value as JsonShape;
}

type JsonShape = Record<string, unknown>;
