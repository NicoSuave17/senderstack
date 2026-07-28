export type GhuntCalendarExposureLevel = "full-events" | "metadata" | "none";

export type GhuntCalendarEvidence = {
  accessRole: string | null;
  conferenceSolutionTypes: string[];
  eventsCount: number;
  exposureLevel: GhuntCalendarExposureLevel;
  public: boolean;
  publicIcsUrl: string | null;
  summary: string | null;
  timeZone: string | null;
  updatedAt: string | null;
};

export type GhuntMapsEvidence = {
  photos: number | null;
  profileUrl: string | null;
  public: boolean;
  ratings: number | null;
  reviews: number | null;
  status: "available" | "blocked" | "empty" | "private" | "unknown";
  totalContributions: number | null;
};

export type GhuntPlayGamesEvidence = {
  achievementsCount: number;
  avatarUrl: string | null;
  lastPlayedAt: string | null;
  lastPlayedGame: string | null;
  playedGamesCount: number;
  playerId: string | null;
  public: boolean;
  username: string | null;
};

export type GhuntGoogleProfile = {
  accountType: "consumer" | "unknown" | "workspace";
  calendar: GhuntCalendarEvidence;
  chatCustomerId: string | null;
  chatEntityType: string | null;
  checkedAt: string;
  coverPhotoUrl: string | null;
  displayName: string | null;
  email: string;
  gaiaId: string | null;
  lastProfileEdit: string | null;
  maps: GhuntMapsEvidence;
  otherUsernames: string[];
  playGames: GhuntPlayGamesEvidence | null;
  profilePhotoUrl: string | null;
  servicesActivated: string[];
  userTypes: string[];
  workspaceDomain: string | null;
  youtubeChannelUrl: string | null;
};

export type GhuntBridgeLookupResponse = {
  checkedAt?: string;
  profile?: GhuntGoogleProfile | null;
  source?: string;
  status?: "error" | "found" | "not-found";
  warnings?: string[];
};

export type GhuntEmailLookupResult = {
  checkedEmail: string;
  firstSeenAt: string;
  lastCheckedAt: string;
  profile: GhuntGoogleProfile | null;
  provider: "ghunt";
  schemaVersion: 1;
  sourceCheckedAt: string;
  status: "found" | "not-found";
  warnings: string[];
};

export type GhuntEmailHistoryItem = {
  accountType: GhuntGoogleProfile["accountType"] | null;
  checkedAt: string;
  displayName: string | null;
  email: string;
  gaiaId: string | null;
  lookupId: string;
  status: GhuntEmailLookupResult["status"];
  warningCount: number;
};

export type GhuntEmailApiResponse = {
  lookupId: string;
  result: GhuntEmailLookupResult;
};
