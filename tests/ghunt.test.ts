import assert from "node:assert/strict";
import test from "node:test";

import {
  buildGhuntEnv,
  createGhuntEmailArgs,
  normalizeGhuntEmailExport,
  resolveCredsPath,
  resolveProfileHome,
  validateProfileName,
} from "../integrations/ghunt/cli";
import {
  buildLocalGhuntRelayUrl,
  buildGhuntBridgeCommands,
  createLocalGhuntRequestInit,
  normalizeGhuntBridgeUrl,
} from "../lib/ghunt/browser";

test("validateProfileName trims and constrains profile names", () => {
  assert.equal(validateProfileName("  default  "), "default");
  assert.throws(() => validateProfileName(""), /Profile names/);
  assert.throws(() => validateProfileName("bad/profile"), /Profile names/);
});

test("profile paths are isolated per local GHunt profile", () => {
  const home = resolveProfileHome("marketing-team");
  const credsPath = resolveCredsPath("marketing-team");

  assert.match(home, /\.senderstack\/ghunt\/profiles\/marketing-team$/);
  assert.match(credsPath, /\.senderstack\/ghunt\/profiles\/marketing-team\/\.malfrats\/ghunt\/creds\.m$/);
});

test("buildGhuntEnv points GHunt at the selected isolated profile home", () => {
  const env = buildGhuntEnv("research");
  assert.match(env.HOME ?? "", /\.senderstack\/ghunt\/profiles\/research$/);
  assert.match(env.USERPROFILE ?? "", /\.senderstack\/ghunt\/profiles\/research$/);
  assert.match(env.XDG_CONFIG_HOME ?? "", /\.senderstack\/ghunt\/profiles\/research\/\.config$/);
  assert.match(env.XDG_CACHE_HOME ?? "", /\.senderstack\/ghunt\/profiles\/research\/\.cache$/);
});

test("createGhuntEmailArgs preserves the GHunt CLI contract", () => {
  assert.deepEqual(createGhuntEmailArgs("security@example.com"), [
    "email",
    "security@example.com",
  ]);
  assert.deepEqual(
    createGhuntEmailArgs("security@example.com", "/tmp/out.json"),
    ["email", "security@example.com", "--json", "/tmp/out.json"],
  );
});

test("normalizeGhuntEmailExport maps GHunt email JSON into SenderStack profile data", () => {
  const normalized = normalizeGhuntEmailExport(
    {
      PROFILE_CONTAINER: {
        calendar: {
          details: {
            id: "calendar-id",
            summary: "Team calendar",
            time_zone: "UTC",
          },
          events: {
            access_role: "reader",
            items: [{ id: "event-1" }],
            summary: "Team calendar",
          },
        },
        maps: {
          stats: {
            Photos: 3,
            Ratings: 4,
            Reviews: 2,
          },
        },
        profile: {
          extendedData: {
            gplusData: {
              isEntrepriseUser: true,
            },
          },
          inAppReachability: {
            PROFILE: {
              apps: ["Drive", "Calendar", "Drive"],
            },
          },
          names: {
            PROFILE: {
              fullname: "Nico Example",
            },
          },
          personId: "123456789012345678901",
          profilePhotos: {
            PROFILE: {
              isDefault: false,
              url: "https://example.com/profile.jpg",
            },
          },
          sourceIds: {
            PROFILE: {
              lastUpdated: "2026/07/27 05:22:00 (UTC)",
            },
          },
        },
      },
    },
    "nico@example.com",
    "2026-07-27T10:22:00.000Z",
  );

  assert.equal(normalized.status, "found");
  assert.equal(normalized.profile?.gaiaId, "123456789012345678901");
  assert.equal(normalized.profile?.displayName, "Nico Example");
  assert.equal(normalized.profile?.profilePhotoUrl, "https://example.com/profile.jpg");
  assert.equal(normalized.profile?.accountType, "workspace");
  assert.equal(normalized.profile?.workspaceDomain, "example.com");
  assert.equal(normalized.profile?.servicesActivated.join(","), "Drive,Calendar");
  assert.equal(normalized.profile?.maps.public, true);
  assert.equal(normalized.profile?.maps.reviews, 2);
  assert.equal(normalized.profile?.maps.ratings, 4);
  assert.equal(normalized.profile?.maps.photos, 3);
  assert.equal(normalized.profile?.maps.totalContributions, 9);
  assert.equal(normalized.profile?.calendar.public, true);
  assert.equal(normalized.profile?.calendar.eventsCount, 1);
  assert.equal(normalized.profile?.calendar.exposureLevel, "full-events");
  assert.equal(normalized.profile?.calendar.timeZone, "UTC");
  assert.equal(normalized.profile?.lastProfileEdit, "2026/07/27 05:22:00 (UTC)");
  assert.equal(normalized.profile?.checkedAt, "2026-07-27T10:22:00.000Z");
});

test("normalizeGhuntBridgeUrl only accepts local loopback URLs", () => {
  assert.equal(
    normalizeGhuntBridgeUrl("http://127.0.0.1:8787/"),
    "http://127.0.0.1:8787",
  );
  assert.equal(
    normalizeGhuntBridgeUrl("http://localhost:8787"),
    "http://localhost:8787",
  );
  assert.throws(() => normalizeGhuntBridgeUrl("https://example.com"), /local/);
});

test("buildGhuntBridgeCommands renders the local setup commands", () => {
  const commands = buildGhuntBridgeCommands({
    bridgeUrl: "http://127.0.0.1:8787",
    profileName: "research",
    token: "bridge-token",
  });

  assert.match(commands.login, /ghunt:login/);
  assert.match(commands.bridge, /ghunt:bridge/);
  assert.match(commands.bridge, /bridge-token/);
  assert.match(commands.bridge, /research/);
});

test("local GHunt requests declare their local address space", () => {
  const controller = new AbortController();
  const init = createLocalGhuntRequestInit({
    method: "POST",
    signal: controller.signal,
  });

  assert.equal(init.method, "POST");
  assert.equal(init.signal, controller.signal);
  assert.equal(init.targetAddressSpace, "local");
});

test("local SenderStack pages use a same-origin GHunt relay", () => {
  assert.equal(
    buildLocalGhuntRelayUrl(
      "http://localhost:3000/account",
      "http://127.0.0.1:8787",
    ),
    "http://localhost:3000/api/ghunt-bridge?bridgeUrl=http%3A%2F%2F127.0.0.1%3A8787",
  );
  assert.equal(
    buildLocalGhuntRelayUrl(
      "https://senderstack.example/account",
      "http://127.0.0.1:8787",
    ),
    null,
  );
});
