import assert from "node:assert/strict";
import { access, readFile, readdir } from "node:fs/promises";
import test from "node:test";

const projectRoot = new URL("../", import.meta.url);

test("production bundle contains the SenderStack product shell", async () => {
  const assetDirectory = new URL("dist/client/assets/", projectRoot);
  const assets = await readdir(assetDirectory);
  const dashboardAsset = assets.find(
    (name) => name.startsWith("SpfDashboard-") && name.endsWith(".js"),
  );
  assert.ok(dashboardAsset, "Expected a compiled SenderStack dashboard asset.");

  const bundle = await readFile(new URL(dashboardAsset, assetDirectory), "utf8");
  assert.match(bundle, /Reveal the stack behind any domain\./);
  assert.match(bundle, /Domain inventory/);
  assert.match(bundle, /Scan domain/);
  assert.match(bundle, /Email detected/);
  assert.match(bundle, /Look up with GHunt/);
  assert.match(bundle, /Email lookups use GHunt only/);
  assert.match(bundle, /GHunt email intelligence/);
  assert.match(bundle, /Tracking & Pixels/);
  assert.match(bundle, /Export all JSON/);
  assert.match(bundle, /Open one category at a time/);
  assert.match(bundle, /Technology and finding history/);
  assert.match(bundle, /DNS observation history/);
  assert.doesNotMatch(bundle, /codex-preview|Your site is taking shape/i);
});

test("production bundle includes health and metadata routes", async () => {
  const serverBundle = await readFile(
    new URL("dist/server/index.js", projectRoot),
    "utf8",
  );
  assert.match(
    serverBundle,
    /SenderStack — Public Domain and Email Intelligence/,
  );
  assert.match(serverBundle, /database:\s*"connected"/);
  assert.match(serverBundle, /service:\s*"domain-intelligence"/);
  assert.match(serverBundle, /x-forwarded-host/);
});

test("removes starter-only assets and packages the social image", async () => {
  const [page, layout, packageJson] = await Promise.all([
    readFile(new URL("app/page.tsx", projectRoot), "utf8"),
    readFile(new URL("app/layout.tsx", projectRoot), "utf8"),
    readFile(new URL("package.json", projectRoot), "utf8"),
  ]);

  assert.match(page, /SpfDashboard/);
  assert.match(layout, /og-domain-intelligence\.png/);
  assert.doesNotMatch(packageJson, /react-loading-skeleton/);
  await assert.rejects(access(new URL("app/_sites-preview", projectRoot)));
  await access(new URL("public/og-domain-intelligence.png", projectRoot));
  await access(new URL("dist/client/og-domain-intelligence.png", projectRoot));
});
