import type {
  AccountExistenceFinding,
  BreachRecord,
  EmailExposureAssessment,
  ExposureLevel,
  GoogleAccountProfile,
  GravatarProfile,
  PasteRecord,
} from "./types";

const HIGH_SENSITIVITY_CLASSES = new Set([
  "passwords",
  "password hashes",
  "email addresses",
  "phone numbers",
  "physical addresses",
  "dates of birth",
  "social security numbers",
  "bank account numbers",
  "credit cards",
  "ip addresses",
]);

const MEDIUM_SENSITIVITY_CLASSES = new Set([
  "usernames",
  "names",
  "genders",
  "geographic locations",
  "profile photos",
]);

export function computeBreachSeverityScore(breaches: BreachRecord[]): number {
  if (breaches.length === 0) return 0;

  let score = 0;
  for (const breach of breaches) {
    let breachScore = 10;

    const recencyBonus = computeRecencyBonus(breach.breachDate);
    breachScore += recencyBonus;

    const sensitivityBonus = computeSensitivityBonus(breach.dataClasses);
    breachScore += sensitivityBonus;

    if (breach.verified) breachScore += 5;

    score += Math.min(breachScore, 30);
  }

  return Math.min(score, 100);
}

export function computeGoogleExposureScore(
  profile: GoogleAccountProfile | null,
): number {
  if (!profile) return 0;

  let score = 0;

  if (profile.mapsReviewsPublic) {
    score += 15;
    if ((profile.mapsReviewsCount ?? 0) > 10) score += 10;
  }

  if (profile.calendarPublic) {
    if (profile.calendarExposureLevel === "full-events") {
      score += 30;
    } else if (profile.calendarExposureLevel === "metadata") {
      score += 10;
    }
  }

  if (profile.youtubeChannelUrl) score += 10;
  if (profile.displayName) score += 5;
  if (profile.profilePhotoUrl) score += 5;
  if (profile.servicesActivated.length > 3) score += 10;
  if (profile.otherUsernames.length > 0) score += 5;

  return Math.min(score, 100);
}

export function computeOverallExposureScore(
  breachScore: number,
  accountCount: number,
  googleScore: number,
  pasteCount: number,
): number {
  const accountScore = Math.min(accountCount * 2, 30);
  const pasteScore = Math.min(pasteCount * 5, 20);

  const weighted =
    breachScore * 0.4 +
    accountScore * 0.3 +
    googleScore * 0.2 +
    pasteScore * 0.1;

  return Math.round(Math.min(weighted, 100));
}

export function computeExposureLevel(score: number): ExposureLevel {
  if (score >= 76) return "critical";
  if (score >= 51) return "high";
  if (score >= 26) return "moderate";
  return "low";
}

export function generateKeyFindings(
  breaches: BreachRecord[],
  accounts: AccountExistenceFinding[],
  googleProfile: GoogleAccountProfile | null,
  pastes: PasteRecord[],
  gravatar: GravatarProfile | null,
): string[] {
  const findings: string[] = [];

  if (breaches.length > 0) {
    const passwordBreaches = breaches.filter((b) =>
      b.dataClasses.some((c) => c.toLowerCase().includes("password")),
    );
    if (passwordBreaches.length > 0) {
      findings.push(
        `Email found in ${breaches.length} breach(es), including ${passwordBreaches.length} that exposed password data.`,
      );
    } else {
      findings.push(`Email found in ${breaches.length} breach(es).`);
    }
  }

  if (accounts.length > 0) {
    findings.push(
      `Account confirmed on ${accounts.length} service(s): ${accounts
        .slice(0, 5)
        .map((a) => a.serviceName)
        .join(", ")}${accounts.length > 5 ? ", and more" : ""}.`,
    );
  }

  if (googleProfile) {
    if (googleProfile.calendarExposureLevel === "full-events") {
      findings.push(
        "Google Calendar is publicly exposed with full event details — critical privacy risk.",
      );
    }
    if (
      googleProfile.mapsReviewsPublic &&
      (googleProfile.mapsReviewsCount ?? 0) > 0
    ) {
      findings.push(
        `Google Maps reviews are public (${googleProfile.mapsReviewsCount} reviews visible).`,
      );
    }
    if (googleProfile.youtubeChannelUrl) {
      findings.push("YouTube channel is publicly linked to this email.");
    }
  }

  if (pastes.length > 0) {
    findings.push(`Email appears in ${pastes.length} public paste(s).`);
  }

  if (gravatar && gravatar.accounts.length > 0) {
    findings.push(
      `Gravatar profile links to ${gravatar.accounts.length} other platform(s).`,
    );
  }

  if (findings.length === 0) {
    findings.push("No significant exposure found from free public sources.");
  }

  return findings.slice(0, 8);
}

export function generateRecommendedActions(
  breaches: BreachRecord[],
  accounts: AccountExistenceFinding[],
  googleProfile: GoogleAccountProfile | null,
  exposureLevel: ExposureLevel,
): string[] {
  const actions: string[] = [];

  const passwordBreaches = breaches.filter((b) =>
    b.dataClasses.some((c) => c.toLowerCase().includes("password")),
  );

  if (passwordBreaches.length > 0) {
    actions.push(
      "Change passwords on services where breaches exposed password data. Use unique passwords per service.",
    );
  }

  if (breaches.length > 5) {
    actions.push(
      "Consider using a password manager and enabling MFA on all accounts.",
    );
  }

  if (googleProfile?.calendarExposureLevel === "full-events") {
    actions.push(
      "Set Google Calendar to private immediately — event details are publicly accessible.",
    );
  }

  if (googleProfile?.mapsReviewsPublic) {
    actions.push(
      "Review Google Maps review visibility settings if location privacy is a concern.",
    );
  }

  if (accounts.length > 15) {
    actions.push(
      "Review and close accounts on services you no longer use to reduce attack surface.",
    );
  }

  if (exposureLevel === "critical" || exposureLevel === "high") {
    actions.push(
      "Consider using email aliases or a separate email for new service registrations.",
    );
  }

  if (actions.length === 0) {
    actions.push("No immediate action required. Monitor for future breaches.");
  }

  return actions.slice(0, 6);
}

export function synthesizeExposure(
  breaches: BreachRecord[],
  accounts: AccountExistenceFinding[],
  googleProfile: GoogleAccountProfile | null,
  pastes: PasteRecord[],
  gravatar: GravatarProfile | null,
): EmailExposureAssessment {
  const breachSeverityScore = computeBreachSeverityScore(breaches);
  const googleExposureScore = computeGoogleExposureScore(googleProfile);
  const overallExposureScore = computeOverallExposureScore(
    breachSeverityScore,
    accounts.filter((a) => a.exists).length,
    googleExposureScore,
    pastes.length,
  );
  const exposureLevel = computeExposureLevel(overallExposureScore);

  return {
    totalBreaches: breaches.length,
    totalAccountsFound: accounts.filter((a) => a.exists).length,
    breachSeverityScore,
    googleExposureScore,
    overallExposureScore,
    exposureLevel,
    keyFindings: generateKeyFindings(
      breaches,
      accounts,
      googleProfile,
      pastes,
      gravatar,
    ),
    recommendedActions: generateRecommendedActions(
      breaches,
      accounts,
      googleProfile,
      exposureLevel,
    ),
  };
}

function computeRecencyBonus(breachDate: string | null): number {
  if (!breachDate) return 0;
  const date = new Date(breachDate);
  if (isNaN(date.getTime())) return 0;

  const now = new Date();
  const yearsAgo =
    (now.getTime() - date.getTime()) / (365.25 * 24 * 60 * 60 * 1000);

  if (yearsAgo < 1) return 8;
  if (yearsAgo < 2) return 6;
  if (yearsAgo < 3) return 4;
  if (yearsAgo < 5) return 2;
  return 0;
}

function computeSensitivityBonus(dataClasses: string[]): number {
  let bonus = 0;
  for (const className of dataClasses) {
    const normalized = className.toLowerCase();
    if (HIGH_SENSITIVITY_CLASSES.has(normalized)) {
      bonus += 4;
    } else if (MEDIUM_SENSITIVITY_CLASSES.has(normalized)) {
      bonus += 2;
    }
  }
  return Math.min(bonus, 12);
}
