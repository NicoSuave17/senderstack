import assert from "node:assert/strict";
import test from "node:test";
import {
  EmailInputError,
  normalizeEmailInput,
  extractEmailDomain,
  computeGravatarMd5,
} from "../lib/email-recon/validate";
import {
  ENUM_RULES,
  substituteEmail,
  matchExistenceSignal,
  isRateLimited,
} from "../lib/email-recon/enum-catalog";
import {
  computeBreachSeverityScore,
  computeGoogleExposureScore,
  computeOverallExposureScore,
  computeExposureLevel,
  synthesizeExposure,
} from "../lib/email-recon/synthesis";
import {
  EMAIL_RECON_STAGE_IDS,
  type EmailReconApiResponse,
  type EmailReconResult,
  type AccountExistenceFinding,
  type BreachRecord,
  type GoogleAccountProfile,
  type PasteRecord,
} from "../lib/email-recon/types";
import { buildGoogleProfileStageResult } from "../lib/email-recon/google-profile";
import { orchestrateEmailRecon } from "../lib/email-recon/orchestrator";
import {
  createEmailReconJsonExport,
  emailReconToCsv,
} from "../lib/email-recon/export";

const EMPTY_EMAIL_RESULT: EmailReconResult = {
  accountExistence: [],
  breaches: [],
  checkedAt: "2026-07-27T20:25:41.354Z",
  checkedEmail: "senderstack-test@example.com",
  coverage: {
    breachSourcesQueried: 1,
    completedStages: [...EMAIL_RECON_STAGE_IDS],
    googleProfileRetrieved: false,
    gravatarRetrieved: false,
    pasteSourcesQueried: 0,
    servicesProbed: 0,
    stageCoverage: [],
  },
  emailDomain: "example.com",
  exposure: {
    breachSeverityScore: 0,
    exposureLevel: "low",
    googleExposureScore: 0,
    keyFindings: [],
    overallExposureScore: 0,
    recommendedActions: [],
    totalAccountsFound: 0,
    totalBreaches: 0,
  },
  googleProfile: null,
  gravatar: null,
  gravatarMd5: "55502f40dc8b7c769880b10874abc9d0",
  pastes: [],
  providerType: "other",
  schemaVersion: 1,
  warnings: [],
};

function emailApiResponse(
  overrides: Partial<EmailReconApiResponse>,
): EmailReconApiResponse {
  return {
    complete: false,
    completedStages: [],
    email: EMPTY_EMAIL_RESULT.checkedEmail,
    nextStage: null,
    progress: 0,
    readyStages: [],
    result: null,
    scanId: "email-scan-1",
    stage: null,
    status: "running",
    ...overrides,
  };
}

test("email orchestration uses the completed stage response without a redundant status read", async () => {
  let statusReads = 0;
  const stages: string[] = [];

  const completed = await orchestrateEmailRecon({
    email: EMPTY_EMAIL_RESULT.checkedEmail,
    fetchStatus: async () => {
      statusReads += 1;
      throw new Error("A completed lookup should not need another status read.");
    },
    pause: async () => undefined,
    runStage: async (_email, _scanId, stage) => {
      stages.push(stage);
      if (stage === "email-foundation") {
        return emailApiResponse({
          completedStages: ["email-foundation"],
          progress: 14,
          readyStages: ["email-synthesis"],
          stage,
        });
      }
      return emailApiResponse({
        complete: true,
        completedStages: [...EMAIL_RECON_STAGE_IDS],
        progress: 100,
        result: EMPTY_EMAIL_RESULT,
        stage,
        status: "complete",
      });
    },
  });

  assert.deepEqual(stages, ["email-foundation", "email-synthesis"]);
  assert.equal(statusReads, 0);
  assert.equal(completed.result, EMPTY_EMAIL_RESULT);
});

test("email orchestration recovers a completed saved result after a lost stage response", async () => {
  let statusReads = 0;

  const completed = await orchestrateEmailRecon({
    email: EMPTY_EMAIL_RESULT.checkedEmail,
    fetchStatus: async () => {
      statusReads += 1;
      return emailApiResponse({
        complete: true,
        completedStages: [...EMAIL_RECON_STAGE_IDS],
        progress: 100,
        result: EMPTY_EMAIL_RESULT,
        status: "complete",
      });
    },
    pause: async () => undefined,
    runStage: async (_email, _scanId, stage) => {
      if (stage === "email-foundation") {
        return emailApiResponse({
          completedStages: ["email-foundation"],
          progress: 14,
          readyStages: ["email-synthesis"],
          stage,
        });
      }
      throw new Error("Connection ended after the server committed the result.");
    },
  });

  assert.equal(statusReads, 1);
  assert.equal(completed.result, EMPTY_EMAIL_RESULT);
});

// --- Validation tests ---

test("normalizeEmailInput lowercases and trims email addresses", () => {
  assert.equal(normalizeEmailInput("  Nico@Invoca.COM  "), "nico@invoca.com");
});

test("normalizeEmailInput rejects invalid emails", () => {
  assert.throws(() => normalizeEmailInput("not-an-email"), EmailInputError);
  assert.throws(() => normalizeEmailInput(""), EmailInputError);
  assert.throws(() => normalizeEmailInput("a@b"), EmailInputError);
  assert.throws(() => normalizeEmailInput("no-at-sign.com"), EmailInputError);
});

test("normalizeEmailInput rejects emails longer than 254 characters", () => {
  const longLocal = "a".repeat(250);
  assert.throws(
    () => normalizeEmailInput(`${longLocal}@example.com`),
    EmailInputError,
  );
});

test("extractEmailDomain extracts the domain from an email", () => {
  assert.equal(extractEmailDomain("nico@invoca.com"), "invoca.com");
  assert.equal(extractEmailDomain("user.name+tag@gmail.com"), "gmail.com");
});

test("extractEmailDomain rejects emails without @", () => {
  assert.throws(() => extractEmailDomain("noatsign"), EmailInputError);
});

test("computeGravatarMd5 produces correct MD5 hash", async () => {
  const md5 = await computeGravatarMd5("test@example.com");
  // Known MD5 of "test@example.com"
  assert.equal(md5, "55502f40dc8b7c769880b10874abc9d0");
});

test("computeGravatarMd5 is case-insensitive", async () => {
  const lower = await computeGravatarMd5("test@example.com");
  const upper = await computeGravatarMd5("TEST@EXAMPLE.COM");
  assert.equal(lower, upper);
});

// --- Enum catalog tests ---

test("ENUM_RULES contains at least 40 service rules", () => {
  assert.ok(
    ENUM_RULES.length >= 40,
    `Expected 40+ rules, got ${ENUM_RULES.length}`,
  );
});

test("ENUM_RULES all have required fields", () => {
  for (const rule of ENUM_RULES) {
    assert.ok(
      rule.serviceName,
      `Rule missing serviceName: ${JSON.stringify(rule)}`,
    );
    assert.ok(
      rule.serviceDomain,
      `Rule missing serviceDomain: ${JSON.stringify(rule)}`,
    );
    assert.ok(rule.probeUrl, `Rule missing probeUrl: ${JSON.stringify(rule)}`);
    assert.ok(
      rule.existenceSignal,
      `Rule missing existenceSignal: ${JSON.stringify(rule)}`,
    );
    assert.ok(
      ["password-reset", "signup-flow", "login-flow", "rate-limited"].includes(
        rule.detectionMethod,
      ),
      `Invalid detectionMethod: ${rule.detectionMethod}`,
    );
  }
});

test("ENUM_RULES have unique service domains", () => {
  const domains = ENUM_RULES.map((r) => r.serviceDomain);
  const unique = new Set(domains);
  assert.equal(domains.length, unique.size, "Duplicate service domains found");
});

test("substituteEmail replaces {email} placeholder", () => {
  const result = substituteEmail(
    "https://example.com/reset?email={email}",
    "test@example.com",
  );
  assert.equal(result, "https://example.com/reset?email=test%40example.com");
});

test("matchExistenceSignal detects body-contains match", () => {
  const rule = ENUM_RULES.find((r) => r.serviceDomain === "twitter.com")!;
  assert.ok(
    matchExistenceSignal("We found your account", 200, rule),
    "Should match existence signal",
  );
  assert.ok(
    !matchExistenceSignal("No account found", 200, rule),
    "Should not match when signal absent",
  );
});

test("matchExistenceSignal detects status-code match", () => {
  const rule = {
    serviceName: "Test",
    serviceDomain: "test.com",
    detectionMethod: "signup-flow" as const,
    probeUrl: "https://test.com/check?email={email}",
    requestMethod: "GET" as const,
    existenceSignal: { type: "status-code" as const, value: "200" },
  };
  assert.ok(matchExistenceSignal("", 200, rule));
  assert.ok(!matchExistenceSignal("", 404, rule));
});

test("isRateLimited detects 429 status code", () => {
  const rule = ENUM_RULES[0];
  assert.ok(isRateLimited("", 429, rule));
  assert.ok(!isRateLimited("", 200, rule));
});

// --- Synthesis tests ---

test("computeBreachSeverityScore returns 0 for no breaches", () => {
  assert.equal(computeBreachSeverityScore([]), 0);
});

test("computeBreachSeverityScore increases with breach count", () => {
  const breach1: BreachRecord = {
    breachName: "Test1",
    breachDate: "2024-01-01",
    dataClasses: ["Email addresses"],
    source: "hibp-public",
    description: null,
    verified: true,
  };
  const breach2: BreachRecord = {
    breachName: "Test2",
    breachDate: "2023-06-01",
    dataClasses: ["Passwords", "Email addresses"],
    source: "hibp-public",
    description: null,
    verified: true,
  };
  const score1 = computeBreachSeverityScore([breach1]);
  const score2 = computeBreachSeverityScore([breach1, breach2]);
  assert.ok(score2 > score1, "More breaches should produce higher score");
  assert.ok(score1 > 0, "Single breach should have positive score");
});

test("computeBreachSeverityScore caps at 100", () => {
  const breaches: BreachRecord[] = Array.from({ length: 10 }, (_, i) => ({
    breachName: `Breach${i}`,
    breachDate: "2024-01-01",
    dataClasses: ["Passwords", "Email addresses", "Phone numbers"],
    source: "hibp-public" as const,
    description: null,
    verified: true,
  }));
  assert.equal(computeBreachSeverityScore(breaches), 100);
});

test("computeGoogleExposureScore returns 0 for null profile", () => {
  assert.equal(computeGoogleExposureScore(null), 0);
});

test("computeGoogleExposureScore increases with calendar exposure", () => {
  const noCalendar: GoogleAccountProfile = {
    email: "test@example.com",
    gaiaId: null,
    displayName: "Test",
    profilePhotoUrl: null,
    accountType: "consumer",
    workspaceDomain: null,
    servicesActivated: [],
    youtubeChannelUrl: null,
    mapsReviewsPublic: false,
    mapsReviewsCount: null,
    calendarPublic: false,
    calendarExposureLevel: "none",
    lastProfileEdit: null,
    otherUsernames: [],
    checkedAt: new Date().toISOString(),
  };
  const fullCalendar: GoogleAccountProfile = {
    ...noCalendar,
    calendarPublic: true,
    calendarExposureLevel: "full-events",
  };
  assert.ok(
    computeGoogleExposureScore(fullCalendar) >
      computeGoogleExposureScore(noCalendar),
  );
});

test("computeOverallExposureScore weights breaches highest", () => {
  const breachHeavy = computeOverallExposureScore(80, 0, 0, 0);
  const accountHeavy = computeOverallExposureScore(0, 40, 0, 0);
  assert.ok(
    breachHeavy > accountHeavy,
    "Breaches should weight higher than accounts",
  );
});

test("computeExposureLevel returns correct levels", () => {
  assert.equal(computeExposureLevel(0), "low");
  assert.equal(computeExposureLevel(25), "low");
  assert.equal(computeExposureLevel(26), "moderate");
  assert.equal(computeExposureLevel(50), "moderate");
  assert.equal(computeExposureLevel(51), "high");
  assert.equal(computeExposureLevel(75), "high");
  assert.equal(computeExposureLevel(76), "critical");
  assert.equal(computeExposureLevel(100), "critical");
});

test("synthesizeExposure produces complete assessment", () => {
  const breaches: BreachRecord[] = [
    {
      breachName: "Adobe",
      breachDate: "2013-10-04",
      dataClasses: ["Email addresses", "Passwords"],
      source: "hibp-public",
      description: null,
      verified: true,
    },
  ];
  const accounts: AccountExistenceFinding[] = [
    {
      serviceName: "GitHub",
      serviceDomain: "github.com",
      exists: true,
      detectionMethod: "password-reset",
      evidence: {
        queryUrl: "https://github.com",
        responseSignal: "sent",
        statusCode: 200,
      },
      partiallyObfuscatedRecoveryEmail: null,
      partiallyObfuscatedRecoveryPhone: null,
      checkedAt: new Date().toISOString(),
    },
  ];
  const pastes: PasteRecord[] = [
    {
      source: "Pastebin",
      title: "leak",
      date: "2024-01-01",
      url: "https://pastebin.com/abc",
      excerpt: null,
    },
  ];

  const result = synthesizeExposure(breaches, accounts, null, pastes, null);

  assert.ok(result.totalBreaches === 1);
  assert.ok(result.totalAccountsFound === 1);
  assert.ok(result.breachSeverityScore > 0);
  assert.ok(result.googleExposureScore === 0);
  assert.ok(result.overallExposureScore > 0);
  assert.ok(
    ["low", "moderate", "high", "critical"].includes(result.exposureLevel),
  );
  assert.ok(result.keyFindings.length > 0);
  assert.ok(result.recommendedActions.length > 0);
});

test("synthesizeExposure handles empty input gracefully", () => {
  const result = synthesizeExposure([], [], null, [], null);
  assert.equal(result.totalBreaches, 0);
  assert.equal(result.totalAccountsFound, 0);
  assert.equal(result.overallExposureScore, 0);
  assert.equal(result.exposureLevel, "low");
  assert.ok(result.keyFindings.length > 0, "Should still have a finding");
});

// --- Stage ID tests ---

test("EMAIL_RECON_STAGE_IDS contains all expected stages", () => {
  const expected = [
    "email-foundation",
    "email-breach",
    "email-paste",
    "email-gravatar",
    "email-account-enum",
    "email-google-profile",
    "email-synthesis",
  ];
  assert.deepEqual([...EMAIL_RECON_STAGE_IDS], expected);
});

test("EMAIL_RECON_STAGE_IDS are unique", () => {
  const ids = [...EMAIL_RECON_STAGE_IDS];
  const unique = new Set(ids);
  assert.equal(ids.length, unique.size, "Stage IDs must be unique");
});

test("buildGoogleProfileStageResult preserves a normalized GHunt profile payload", () => {
  const stageResult = buildGoogleProfileStageResult("nico@example.com", {
    checkedAt: "2026-07-27T10:00:00.000Z",
    profile: {
      accountType: "workspace",
      calendarExposureLevel: "full-events",
      calendarPublic: true,
      checkedAt: "2026-07-27T10:00:00.000Z",
      displayName: "Nico Example",
      email: "ignored@example.com",
      gaiaId: "123456789012345678901",
      lastProfileEdit: "2026/07/27 05:22:00 (UTC)",
      mapsReviewsCount: 12,
      mapsReviewsPublic: true,
      otherUsernames: ["nico", "nico"],
      profilePhotoUrl: "https://example.com/profile.jpg",
      servicesActivated: ["Drive", "Calendar", "Drive"],
      workspaceDomain: "example.com",
      youtubeChannelUrl: null,
    },
    source: "ghunt-local",
    status: "found",
    warnings: ["Bridge used"],
  });

  assert.equal(stageResult.stage, "email-google-profile");
  assert.equal(stageResult.googleProfile?.email, "nico@example.com");
  assert.equal(stageResult.googleProfile?.accountType, "workspace");
  assert.equal(stageResult.googleProfile?.servicesActivated.join(","), "Drive,Calendar");
  assert.equal(stageResult.googleProfile?.otherUsernames.join(","), "nico");
  assert.equal(stageResult.coverage?.status, "complete");
  assert.equal(stageResult.coverage?.recordsFound, 1);
  assert.equal(stageResult.warnings.join(","), "Bridge used");
});

test("email exports preserve exposure, evidence, coverage, and dates", () => {
  const checkedAt = "2026-07-27T10:00:00.000Z";
  const result = {
    accountExistence: [],
    breaches: [
      {
        breachDate: "2024-01-01",
        breachName: "Example",
        dataClasses: ["Email addresses"],
        description: null,
        source: "hibp-public",
        verified: true,
      },
    ],
    checkedAt,
    checkedEmail: "test@example.com",
    coverage: {
      breachSourcesQueried: 1,
      completedStages: [...EMAIL_RECON_STAGE_IDS],
      googleProfileRetrieved: false,
      gravatarRetrieved: false,
      pasteSourcesQueried: 0,
      servicesProbed: 0,
      stageCoverage: [
        {
          note: null,
          recordsFound: 1,
          servicesProbed: 0,
          sourcesQueried: 1,
          stage: "email-breach",
          status: "complete",
        },
      ],
    },
    emailDomain: "example.com",
    exposure: {
      breachSeverityScore: 25,
      exposureLevel: "moderate",
      googleExposureScore: 0,
      keyFindings: ["Email found in one breach."],
      overallExposureScore: 30,
      recommendedActions: ["Enable MFA."],
      totalAccountsFound: 0,
      totalBreaches: 1,
    },
    googleProfile: null,
    gravatar: null,
    gravatarMd5: "hash",
    pastes: [],
    providerType: "other",
    schemaVersion: 1,
    warnings: [],
  } satisfies import("../lib/email-recon/types").EmailReconResult;

  const json = createEmailReconJsonExport(result, checkedAt);
  assert.equal(json.record.checkedEmail, "test@example.com");
  const csv = emailReconToCsv(result);
  assert.match(csv, /email-breach/);
  assert.match(csv, /Email addresses/);
  assert.match(csv, /2026-07-27T10:00:00.000Z/);
});
