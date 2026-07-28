import type { GhuntEmailLookupResult } from "./types";

const COLUMNS = [
  "email",
  "section",
  "name",
  "value",
  "status",
  "source",
  "first_seen_at",
  "last_checked_at",
  "metadata",
] as const;

type Column = (typeof COLUMNS)[number];
type CsvRow = Record<Column, string>;

export function createGhuntEmailJsonExport(
  result: GhuntEmailLookupResult,
  exportedAt = new Date().toISOString(),
) {
  return {
    exportVersion: 1,
    exportedAt,
    record: result,
    source: "GHunt via the user-authenticated SenderStack local bridge",
  };
}

export function ghuntEmailToCsv(result: GhuntEmailLookupResult): string {
  const rows: CsvRow[] = [];
  const add = (row: Partial<CsvRow>) => {
    rows.push({
      email: result.checkedEmail,
      first_seen_at: result.firstSeenAt,
      last_checked_at: result.lastCheckedAt,
      metadata: "",
      name: "",
      section: "",
      source: "ghunt-local",
      status: "",
      value: "",
      ...row,
    });
  };

  add({
    name: "GHunt lookup",
    section: "summary",
    status: result.status,
    value: result.sourceCheckedAt,
  });

  const profile = result.profile;
  if (profile) {
    add({
      metadata: json({
        chatCustomerId: profile.chatCustomerId,
        chatEntityType: profile.chatEntityType,
        userTypes: profile.userTypes,
      }),
      name: "Google identity",
      section: "profile",
      status: profile.accountType,
      value: profile.gaiaId ?? "",
    });
    add({
      metadata: json(profile.maps),
      name: "Google Maps",
      section: "google-services",
      status: profile.maps.status,
      value: String(profile.maps.totalContributions ?? ""),
    });
    add({
      metadata: json(profile.calendar),
      name: "Google Calendar",
      section: "google-services",
      status: profile.calendar.exposureLevel,
      value: String(profile.calendar.eventsCount),
    });
    if (profile.playGames) {
      add({
        metadata: json(profile.playGames),
        name: "Google Play Games",
        section: "google-services",
        status: profile.playGames.public ? "public" : "observed",
        value: profile.playGames.username ?? profile.playGames.playerId ?? "",
      });
    }
    for (const service of profile.servicesActivated) {
      add({
        name: service,
        section: "activated-services",
        status: "observed",
      });
    }
  }

  for (const warning of result.warnings) {
    add({
      name: "GHunt note",
      section: "warnings",
      status: "warning",
      value: warning,
    });
  }

  return [
    COLUMNS.map(csvCell).join(","),
    ...rows.map((row) =>
      COLUMNS.map((column) => csvCell(row[column])).join(","),
    ),
  ].join("\n");
}

function csvCell(value: string): string {
  return `"${value.replaceAll('"', '""')}"`;
}

function json(value: unknown): string {
  return JSON.stringify(value);
}
