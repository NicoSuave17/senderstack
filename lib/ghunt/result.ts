import type {
  GhuntBridgeLookupResponse,
  GhuntCalendarEvidence,
  GhuntEmailLookupResult,
  GhuntGoogleProfile,
  GhuntMapsEvidence,
  GhuntPlayGamesEvidence,
} from "./types";

export class GhuntEmailInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GhuntEmailInputError";
  }
}

export function normalizeGhuntEmailInput(value: string): string {
  const email = value.trim().toLowerCase();
  if (!email || email.length > 254 || /\s/.test(email)) {
    throw new GhuntEmailInputError("Enter a valid email address.");
  }

  const at = email.lastIndexOf("@");
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  if (
    at <= 0 ||
    local.length > 64 ||
    !domain.includes(".") ||
    domain.startsWith(".") ||
    domain.endsWith(".") ||
    !/^[a-z0-9.-]+$/.test(domain)
  ) {
    throw new GhuntEmailInputError("Enter a valid email address.");
  }
  return email;
}

export function normalizeGhuntBridgeLookup(
  email: string,
  payload: unknown,
): GhuntBridgeLookupResponse {
  const record = asRecord(payload);
  if (!record) {
    throw new GhuntEmailInputError(
      "GHunt returned an unreadable result. Restart the bridge and try again.",
    );
  }

  const status = readString(record, "status");
  if (status !== "found" && status !== "not-found") {
    const message =
      readString(record, "error") ??
      readString(record, "message") ??
      "GHunt did not complete the lookup.";
    throw new GhuntEmailInputError(message);
  }

  const checkedAt = validDateString(readString(record, "checkedAt"));
  const profile =
    status === "found"
      ? normalizeGhuntGoogleProfile(email, record.profile, checkedAt)
      : null;
  if (status === "found" && !profile) {
    throw new GhuntEmailInputError(
      "GHunt reported a match but did not return a readable profile.",
    );
  }

  return {
    checkedAt,
    profile,
    source: "ghunt-local",
    status,
    warnings: uniqueStrings(readStringArray(record, "warnings")),
  };
}

export function buildGhuntEmailLookupResult(
  email: string,
  payload: unknown,
  dates: {
    firstSeenAt: string;
    lastCheckedAt: string;
  },
): GhuntEmailLookupResult {
  const lookup = normalizeGhuntBridgeLookup(email, payload);
  return {
    checkedEmail: email,
    firstSeenAt: dates.firstSeenAt,
    lastCheckedAt: dates.lastCheckedAt,
    profile: lookup.profile ?? null,
    provider: "ghunt",
    schemaVersion: 1,
    sourceCheckedAt: lookup.checkedAt ?? dates.lastCheckedAt,
    status: lookup.status === "found" ? "found" : "not-found",
    warnings: lookup.warnings ?? [],
  };
}

export function normalizeGhuntEmailExport(
  payload: unknown,
  email: string,
  checkedAt = new Date().toISOString(),
): {
  checkedAt: string;
  profile: GhuntGoogleProfile | null;
  status: "found" | "not-found";
  warnings: string[];
} {
  const root = asRecord(payload);
  if (!root) {
    return notFoundResult(checkedAt, "GHunt returned an empty export.");
  }

  const exportedStatus = readString(root, "status");
  const warnings = uniqueStrings(readStringArray(root, "warnings"));
  if (exportedStatus === "not-found") {
    return {
      checkedAt,
      profile: null,
      status: "not-found",
      warnings:
        warnings.length > 0
          ? warnings
          : ["GHunt did not find a public Google account."],
    };
  }

  const data = asRecord(root.data) ?? root;
  const container = findProfileContainer(data);
  if (!container) {
    return notFoundResult(
      checkedAt,
      warnings[0] ?? "GHunt did not find a public Google account.",
    );
  }

  const profile = normalizeRawGhuntProfile(email, container, checkedAt);
  if (!profile) {
    return notFoundResult(
      checkedAt,
      "GHunt returned an unexpected profile export.",
    );
  }

  return {
    checkedAt,
    profile,
    status: "found",
    warnings,
  };
}

function normalizeRawGhuntProfile(
  email: string,
  container: JsonShape,
  checkedAt: string,
): GhuntGoogleProfile | null {
  const profileData = asRecord(container.profile);
  if (!profileData) return null;

  const personId = readString(profileData, "personId");
  const names = asRecord(profileData.names);
  const profileName = asRecord(names?.PROFILE);
  const photos = asRecord(profileData.profilePhotos);
  const profilePhoto = asRecord(photos?.PROFILE);
  const coverPhotos = asRecord(profileData.coverPhotos);
  const coverPhoto = asRecord(coverPhotos?.PROFILE);
  const sourceIds = asRecord(profileData.sourceIds);
  const profileSource = asRecord(sourceIds?.PROFILE);
  const profileInfos = asRecord(profileData.profileInfos);
  const profileInfo = asRecord(profileInfos?.PROFILE);
  const extendedData = asRecord(profileData.extendedData);
  const gplusData = asRecord(extendedData?.gplusData);
  const dynamiteData = asRecord(extendedData?.dynamiteData);
  const inAppReachability = asRecord(profileData.inAppReachability);
  const reachabilityProfile = asRecord(inAppReachability?.PROFILE);
  const enterprise = readBoolean(gplusData, "isEntrepriseUser");

  return {
    accountType: enterprise ? "workspace" : personId ? "consumer" : "unknown",
    calendar: normalizeCalendar(email, container.calendar),
    chatCustomerId: readNullableString(dynamiteData, "customerId"),
    chatEntityType: readNullableString(dynamiteData, "entityType"),
    checkedAt,
    coverPhotoUrl:
      coverPhoto && !readBoolean(coverPhoto, "isDefault")
        ? readNullableString(coverPhoto, "url")
        : null,
    displayName: readNullableString(profileName, "fullname"),
    email,
    gaiaId: personId,
    lastProfileEdit: readNullableString(profileSource, "lastUpdated"),
    maps: normalizeMaps(personId, container.maps),
    otherUsernames: calendarOtherNames(container.calendar, email),
    playGames: normalizePlayGames(container.play_games),
    profilePhotoUrl:
      profilePhoto && !readBoolean(profilePhoto, "isDefault")
        ? readNullableString(profilePhoto, "url")
        : null,
    servicesActivated: uniqueStrings(readStringArray(reachabilityProfile, "apps")),
    userTypes: uniqueStrings(readStringArray(profileInfo, "userTypes")),
    workspaceDomain: enterprise ? emailDomain(email) : null,
    youtubeChannelUrl: null,
  };
}

function normalizeGhuntGoogleProfile(
  email: string,
  value: unknown,
  fallbackCheckedAt: string,
): GhuntGoogleProfile | null {
  const record = asRecord(value);
  if (!record) return null;

  return {
    accountType: readAccountType(readString(record, "accountType")),
    calendar: normalizeCalendarShape(record.calendar),
    chatCustomerId: readNullableString(record, "chatCustomerId"),
    chatEntityType: readNullableString(record, "chatEntityType"),
    checkedAt: validDateString(readString(record, "checkedAt"), fallbackCheckedAt),
    coverPhotoUrl: readNullableString(record, "coverPhotoUrl"),
    displayName: readNullableString(record, "displayName"),
    email,
    gaiaId: readNullableString(record, "gaiaId"),
    lastProfileEdit: readNullableString(record, "lastProfileEdit"),
    maps: normalizeMapsShape(record.maps),
    otherUsernames: uniqueStrings(readStringArray(record, "otherUsernames")),
    playGames: normalizePlayGamesShape(record.playGames),
    profilePhotoUrl: readNullableString(record, "profilePhotoUrl"),
    servicesActivated: uniqueStrings(
      readStringArray(record, "servicesActivated"),
    ),
    userTypes: uniqueStrings(readStringArray(record, "userTypes")),
    workspaceDomain: readNullableString(record, "workspaceDomain"),
    youtubeChannelUrl: readNullableString(record, "youtubeChannelUrl"),
  };
}

function normalizeMaps(
  gaiaId: string | null,
  value: unknown,
): GhuntMapsEvidence {
  const maps = asRecord(value);
  const stats = asRecord(maps?.stats);
  const rawStatus = readString(maps, "status");
  const status =
    rawStatus === "failed"
      ? "blocked"
      : rawStatus === "empty"
        ? "empty"
        : rawStatus === "private"
          ? "private"
          : stats
            ? "available"
            : "unknown";
  const reviews = readNullableNumber(stats, "Reviews");
  const ratings = readNullableNumber(stats, "Ratings");
  const photos = readNullableNumber(stats, "Photos");
  return {
    photos,
    profileUrl: gaiaId
      ? `https://www.google.com/maps/contrib/${gaiaId}/reviews`
      : null,
    public: status === "available",
    ratings,
    reviews,
    status,
    totalContributions: sumNullable([reviews, ratings, photos]),
  };
}

function normalizeMapsShape(value: unknown): GhuntMapsEvidence {
  const record = asRecord(value);
  if (!record) return emptyMaps();
  const status = readString(record, "status");
  return {
    photos: readNullableNumber(record, "photos"),
    profileUrl: readNullableString(record, "profileUrl"),
    public: record.public === true,
    ratings: readNullableNumber(record, "ratings"),
    reviews: readNullableNumber(record, "reviews"),
    status:
      status === "available" ||
      status === "blocked" ||
      status === "empty" ||
      status === "private"
        ? status
        : "unknown",
    totalContributions: readNullableNumber(record, "totalContributions"),
  };
}

function normalizeCalendar(email: string, value: unknown): GhuntCalendarEvidence {
  const calendar = asRecord(value);
  const details = asRecord(calendar?.details);
  const events = asRecord(calendar?.events);
  const items = asArray(events?.items);
  const isPublic = details !== null || events !== null;
  const conference = asRecord(details?.conference_properties);
  return {
    accessRole: readNullableString(events, "access_role"),
    conferenceSolutionTypes: uniqueStrings(
      readStringArray(conference, "allowed_conference_solution_types"),
    ),
    eventsCount: items.length,
    exposureLevel: !isPublic
      ? "none"
      : items.length > 0
        ? "full-events"
        : "metadata",
    public: isPublic,
    publicIcsUrl: isPublic
      ? `https://calendar.google.com/calendar/ical/${encodeURIComponent(email)}/public/basic.ics`
      : null,
    summary:
      readNullableString(details, "summary") ??
      readNullableString(events, "summary"),
    timeZone:
      readNullableString(details, "time_zone") ??
      readNullableString(events, "time_zone"),
    updatedAt: readNullableString(events, "updated"),
  };
}

function normalizeCalendarShape(value: unknown): GhuntCalendarEvidence {
  const record = asRecord(value);
  if (!record) return emptyCalendar();
  const exposure = readString(record, "exposureLevel");
  return {
    accessRole: readNullableString(record, "accessRole"),
    conferenceSolutionTypes: uniqueStrings(
      readStringArray(record, "conferenceSolutionTypes"),
    ),
    eventsCount: readNonNegativeInteger(record, "eventsCount"),
    exposureLevel:
      exposure === "full-events" || exposure === "metadata"
        ? exposure
        : "none",
    public: record.public === true,
    publicIcsUrl: readNullableString(record, "publicIcsUrl"),
    summary: readNullableString(record, "summary"),
    timeZone: readNullableString(record, "timeZone"),
    updatedAt: readNullableString(record, "updatedAt"),
  };
}

function calendarOtherNames(value: unknown, email: string): string[] {
  const calendar = asRecord(value);
  const events = asRecord(calendar?.events);
  const names = asArray(events?.items).flatMap((item) => {
    const event = asRecord(item);
    const creator = asRecord(event?.creator);
    const creatorEmail = readString(creator, "email");
    const displayName = readString(creator, "display_name");
    return creatorEmail === email && displayName ? [displayName] : [];
  });
  return uniqueStrings(names);
}

function normalizePlayGames(value: unknown): GhuntPlayGamesEvidence | null {
  const player = asRecord(value);
  if (!player) return null;
  const profile = asRecord(player.profile);
  const settings = asRecord(profile?.profile_settings);
  const lastPlayed = asRecord(profile?.last_played_app);
  return {
    achievementsCount: asArray(player.achievements).length,
    avatarUrl: readNullableString(profile, "avatar_url"),
    lastPlayedAt: readNullableString(lastPlayed, "timestamp_millis"),
    lastPlayedGame: readNullableString(lastPlayed, "app_name"),
    playedGamesCount: asArray(player.played_games).length,
    playerId:
      readNullableString(profile, "id") ??
      readNullableString(profile, "display_name"),
    public: settings?.profile_visible === true,
    username:
      readNullableString(profile, "gamertag") ??
      readNullableString(profile, "display_name"),
  };
}

function normalizePlayGamesShape(
  value: unknown,
): GhuntPlayGamesEvidence | null {
  const record = asRecord(value);
  if (!record) return null;
  return {
    achievementsCount: readNonNegativeInteger(record, "achievementsCount"),
    avatarUrl: readNullableString(record, "avatarUrl"),
    lastPlayedAt: readNullableString(record, "lastPlayedAt"),
    lastPlayedGame: readNullableString(record, "lastPlayedGame"),
    playedGamesCount: readNonNegativeInteger(record, "playedGamesCount"),
    playerId: readNullableString(record, "playerId"),
    public: record.public === true,
    username: readNullableString(record, "username"),
  };
}

function emptyMaps(): GhuntMapsEvidence {
  return {
    photos: null,
    profileUrl: null,
    public: false,
    ratings: null,
    reviews: null,
    status: "unknown",
    totalContributions: null,
  };
}

function emptyCalendar(): GhuntCalendarEvidence {
  return {
    accessRole: null,
    conferenceSolutionTypes: [],
    eventsCount: 0,
    exposureLevel: "none",
    public: false,
    publicIcsUrl: null,
    summary: null,
    timeZone: null,
    updatedAt: null,
  };
}

function notFoundResult(checkedAt: string, warning: string) {
  return {
    checkedAt,
    profile: null,
    status: "not-found" as const,
    warnings: [warning],
  };
}

function findProfileContainer(root: JsonShape): JsonShape | null {
  for (const value of Object.values(root)) {
    const record = asRecord(value);
    if (record && "profile" in record) return record;
  }
  return null;
}

function readAccountType(
  value: string | null,
): GhuntGoogleProfile["accountType"] {
  return value === "consumer" || value === "workspace" ? value : "unknown";
}

function validDateString(
  value: string | null,
  fallback = new Date().toISOString(),
): string {
  if (!value) return fallback;
  return Number.isNaN(new Date(value).getTime()) ? fallback : value;
}

function sumNullable(values: Array<number | null>): number | null {
  const numbers = values.filter((value): value is number => value !== null);
  return numbers.length > 0
    ? numbers.reduce((sum, value) => sum + value, 0)
    : null;
}

function emailDomain(email: string): string {
  return email.split("@")[1] ?? "";
}

function readNonNegativeInteger(value: JsonShape, key: string): number {
  const selected = value[key];
  return typeof selected === "number" &&
    Number.isInteger(selected) &&
    selected >= 0
    ? selected
    : 0;
}

function readNullableNumber(
  value: JsonShape | null,
  key: string,
): number | null {
  if (!value) return null;
  const selected = value[key];
  return typeof selected === "number" && Number.isFinite(selected)
    ? selected
    : null;
}

function readBoolean(value: JsonShape | null, key: string): boolean {
  return value?.[key] === true;
}

function readString(value: JsonShape | null, key: string): string | null {
  if (!value) return null;
  const selected = value[key];
  return typeof selected === "string" && selected.trim()
    ? selected.trim()
    : null;
}

function readNullableString(
  value: JsonShape | null,
  key: string,
): string | null {
  return readString(value, key);
}

function readStringArray(value: JsonShape | null, key: string): string[] {
  if (!value) return [];
  const selected = value[key];
  return Array.isArray(selected)
    ? selected.filter((item): item is string => typeof item === "string")
    : [];
}

function uniqueStrings(values: string[]): string[] {
  const seen = new Set<string>();
  const output: string[] = [];
  for (const value of values) {
    const trimmed = value.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    output.push(trimmed);
  }
  return output;
}

function asRecord(value: unknown): JsonShape | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as JsonShape;
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

type JsonShape = Record<string, unknown>;
