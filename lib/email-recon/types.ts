export type EmailProviderType =
  | "apple"
  | "gmail"
  | "google-workspace"
  | "microsoft"
  | "other"
  | "proton"
  | "yahoo";

export type BreachSource = "breachdirectory" | "hibp-public" | "intelx-free";

export type BreachRecord = {
  breachName: string;
  breachDate: string | null;
  dataClasses: string[];
  source: BreachSource;
  description: string | null;
  verified: boolean;
};

export type PasteRecord = {
  source: string;
  title: string | null;
  date: string | null;
  url: string;
  excerpt: string | null;
};

export type AccountDetectionMethod =
  "login-flow" | "password-reset" | "rate-limited" | "signup-flow";

export type AccountExistenceEvidence = {
  queryUrl: string;
  responseSignal: string;
  statusCode: number | null;
};

export type AccountExistenceFinding = {
  serviceName: string;
  serviceDomain: string;
  exists: boolean;
  detectionMethod: AccountDetectionMethod;
  evidence: AccountExistenceEvidence;
  partiallyObfuscatedRecoveryEmail: string | null;
  partiallyObfuscatedRecoveryPhone: string | null;
  checkedAt: string;
};

export type CalendarExposureLevel = "full-events" | "metadata" | "none";

export type GoogleAccountProfile = {
  email: string;
  gaiaId: string | null;
  displayName: string | null;
  profilePhotoUrl: string | null;
  accountType: "consumer" | "unknown" | "workspace";
  workspaceDomain: string | null;
  servicesActivated: string[];
  youtubeChannelUrl: string | null;
  mapsReviewsPublic: boolean;
  mapsReviewsCount: number | null;
  calendarPublic: boolean;
  calendarExposureLevel: CalendarExposureLevel;
  lastProfileEdit: string | null;
  otherUsernames: string[];
  checkedAt: string;
};

export type GravatarLinkedAccount = {
  platform: string;
  url: string;
};

export type GravatarProfile = {
  hash: string;
  profileUrl: string | null;
  displayName: string | null;
  aboutMe: string | null;
  accounts: GravatarLinkedAccount[];
  avatarUrl: string;
};

export type ExposureLevel = "critical" | "high" | "low" | "moderate";

export type EmailExposureAssessment = {
  totalBreaches: number;
  totalAccountsFound: number;
  breachSeverityScore: number;
  googleExposureScore: number;
  overallExposureScore: number;
  exposureLevel: ExposureLevel;
  keyFindings: string[];
  recommendedActions: string[];
};

export type EmailReconCoverage = {
  completedStages: EmailReconStageId[];
  breachSourcesQueried: number;
  pasteSourcesQueried: number;
  servicesProbed: number;
  stageCoverage: EmailReconStageCoverage[];
  googleProfileRetrieved: boolean;
  gravatarRetrieved: boolean;
};

export type EmailReconStageCoverage = {
  note: string | null;
  recordsFound: number;
  servicesProbed: number;
  sourcesQueried: number;
  stage: EmailReconStageId;
  status: "complete" | "not-configured" | "partial" | "unavailable";
};

export type EmailReconStageResult = {
  coverage?: EmailReconStageCoverage;
  email: string;
  stage: EmailReconStageId;
  warnings: string[];
  breaches?: BreachRecord[];
  pastes?: PasteRecord[];
  accountExistence?: AccountExistenceFinding[];
  googleProfile?: GoogleAccountProfile | null;
  gravatar?: GravatarProfile | null;
};

export type EmailReconResult = {
  checkedEmail: string;
  checkedAt: string;
  providerType: EmailProviderType;
  emailDomain: string;
  gravatarMd5: string;
  breaches: BreachRecord[];
  pastes: PasteRecord[];
  accountExistence: AccountExistenceFinding[];
  googleProfile: GoogleAccountProfile | null;
  gravatar: GravatarProfile | null;
  exposure: EmailExposureAssessment;
  coverage: EmailReconCoverage;
  warnings: string[];
  schemaVersion: 1;
};

export type EmailReconHistoryItem = {
  breachCount: number;
  checkedAt: string;
  email: string;
  exposureLevel: ExposureLevel;
  exposureScore: number;
  pasteCount: number;
  scanId: string;
  warningCount: number;
};

export type EmailReconScanSession = {
  apiKeyId?: string | null;
  completedStages: EmailReconStageId[];
  email: string;
  id: string;
  requestedVia?: "api" | "web";
  result: EmailReconResult | null;
  stageResults: Partial<Record<EmailReconStageId, EmailReconStageResult>>;
  startedAt: number;
  status: "complete" | "failed" | "finalizing" | "running";
  updatedAt: number;
  userId?: string | null;
};

export const EMAIL_RECON_STAGE_IDS = [
  "email-foundation",
  "email-breach",
  "email-paste",
  "email-gravatar",
  "email-account-enum",
  "email-google-profile",
  "email-synthesis",
] as const;

export type EmailReconStageId = (typeof EMAIL_RECON_STAGE_IDS)[number];

export type EmailReconApiResponse = {
  complete: boolean;
  completedStages: EmailReconStageId[];
  email: string | null;
  error?: string;
  nextStage: EmailReconStageId | null;
  progress: number;
  readyStages: EmailReconStageId[];
  result: EmailReconResult | null;
  scanId: string;
  stage: EmailReconStageId | null;
  status: EmailReconScanSession["status"];
};
