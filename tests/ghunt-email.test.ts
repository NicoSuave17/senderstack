import assert from "node:assert/strict";
import test from "node:test";

import {
  buildGhuntEmailLookupResult,
  normalizeGhuntBridgeLookup,
  normalizeGhuntEmailInput,
} from "../lib/ghunt/result";
import {
  createGhuntEmailJsonExport,
  ghuntEmailToCsv,
} from "../lib/ghunt/export";
import type { GhuntGoogleProfile } from "../lib/ghunt/types";

const CHECKED_AT = "2026-07-28T01:00:00.000Z";

const PROFILE: GhuntGoogleProfile = {
  accountType: "workspace",
  calendar: {
    accessRole: "reader",
    conferenceSolutionTypes: ["hangoutsMeet"],
    eventsCount: 3,
    exposureLevel: "full-events",
    public: true,
    publicIcsUrl:
      "https://calendar.google.com/calendar/ical/person%40example.com/public/basic.ics",
    summary: "Public calendar",
    timeZone: "America/Toronto",
    updatedAt: "2026-07-27T20:00:00.000Z",
  },
  chatCustomerId: "C0123",
  chatEntityType: "PERSON",
  checkedAt: CHECKED_AT,
  coverPhotoUrl: null,
  displayName: "Nico Example",
  email: "person@example.com",
  gaiaId: "123456789012345678901",
  lastProfileEdit: "2026-07-27T19:00:00.000Z",
  maps: {
    photos: 2,
    profileUrl:
      "https://www.google.com/maps/contrib/123456789012345678901/reviews",
    public: true,
    ratings: 4,
    reviews: 3,
    status: "available",
    totalContributions: 9,
  },
  otherUsernames: ["Nico"],
  playGames: {
    achievementsCount: 12,
    avatarUrl: null,
    lastPlayedAt: null,
    lastPlayedGame: null,
    playedGamesCount: 2,
    playerId: "player-1",
    public: true,
    username: "nico-player",
  },
  profilePhotoUrl: null,
  servicesActivated: ["Drive", "Calendar"],
  userTypes: ["GOOGLE_USER"],
  workspaceDomain: "example.com",
  youtubeChannelUrl: null,
};

test("normalizes email input without non-GHunt side effects", () => {
  assert.equal(normalizeGhuntEmailInput(" Person@Example.com "), "person@example.com");
  assert.throws(() => normalizeGhuntEmailInput("example.com"), /valid email/);
});

test("accepts a normalized found result from the local GHunt bridge", () => {
  const normalized = normalizeGhuntBridgeLookup("person@example.com", {
    checkedAt: CHECKED_AT,
    profile: PROFILE,
    source: "ghunt-local",
    status: "found",
    warnings: ["Maps was rate-limited."],
  });

  assert.equal(normalized.status, "found");
  assert.equal(normalized.profile?.gaiaId, PROFILE.gaiaId);
  assert.equal(normalized.profile?.maps.reviews, 3);
  assert.equal(normalized.profile?.calendar.eventsCount, 3);
  assert.deepEqual(normalized.warnings, ["Maps was rate-limited."]);
});

test("rejects a fake successful GHunt result without a profile", () => {
  assert.throws(
    () =>
      normalizeGhuntBridgeLookup("person@example.com", {
        status: "found",
      }),
    /did not return a readable profile/,
  );
});

test("builds a GHunt-only dated result and complete exports", () => {
  const result = buildGhuntEmailLookupResult(
    "person@example.com",
    {
      checkedAt: CHECKED_AT,
      profile: PROFILE,
      status: "found",
      warnings: [],
    },
    {
      firstSeenAt: "2026-07-27T01:00:00.000Z",
      lastCheckedAt: "2026-07-28T01:00:05.000Z",
    },
  );

  const json = createGhuntEmailJsonExport(
    result,
    "2026-07-28T01:01:00.000Z",
  );
  const csv = ghuntEmailToCsv(result);

  assert.equal(result.provider, "ghunt");
  assert.equal(result.status, "found");
  assert.equal(json.record.profile?.maps.totalContributions, 9);
  assert.match(csv, /"Google identity"/);
  assert.match(csv, /"Google Maps"/);
  assert.match(csv, /"Google Calendar"/);
  assert.match(csv, /"Google Play Games"/);
});

test("preserves an explicit GHunt not-found result without inventing absence", () => {
  const result = buildGhuntEmailLookupResult(
    "person@example.com",
    {
      checkedAt: CHECKED_AT,
      profile: null,
      status: "not-found",
      warnings: ["GHunt did not find a public Google account."],
    },
    {
      firstSeenAt: CHECKED_AT,
      lastCheckedAt: CHECKED_AT,
    },
  );

  assert.equal(result.status, "not-found");
  assert.equal(result.profile, null);
  assert.equal(result.warnings.length, 1);
});
