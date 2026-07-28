# GHunt bridge and CLI

SenderStack can use GHunt as a local, user-authenticated Google-profile source.
The key constraint is simple: Google credentials stay on the user&apos;s machine.
SenderStack only reads the normalized profile response from a local bridge.

## What gets installed

`npm run ghunt:setup` creates a project-local Python virtual environment under
`.senderstack/ghunt/venv` and installs `ghunt==2.3.4`.

If the machine&apos;s default Python is older than GHunt&apos;s minimum, setup uses
`uv` to bootstrap a compatible Python 3.11 environment automatically.

GHunt keeps its own session under:

```text
.senderstack/ghunt/profiles/<profile>/.malfrats/ghunt/creds.m
```

Each profile name is isolated. That means you can keep separate Google
accounts, but they never share a credential file.

## Login flow

Use the GHunt login command in the selected local profile:

```bash
npm run ghunt:login -- --profile default
```

GHunt will prompt for one of its supported login paths:

- GHunt Companion extension listener;
- pasted base64-auth bundle;
- pasted `oauth2_4/...` token; or
- pasted `aas_et/...` master token.

The bridge never copies those credentials into SenderStack&apos;s database or API
keys. The bridge only reuses the local GHunt session file for lookups.

## Bridge flow

Start the bridge locally, then save the bridge details in SenderStack&apos;s
account settings:

```bash
npm run ghunt:setup
npm run ghunt:login -- --profile default
npm run ghunt:bridge -- --profile default --host 127.0.0.1 --port 8787 --token "your-bridge-secret"
```

The bridge exposes:

- `GET /health`
- `POST /google-profile`

When SenderStack itself runs on `localhost`, the browser uses SenderStack&apos;s
same-origin `/api/ghunt-bridge` relay to reach the loopback bridge. This avoids
Chromium local-network restrictions without exposing the relay on a deployed
SenderStack host. A published SenderStack site connects to the local bridge
directly and the browser may ask the user to allow local-network access.

`POST /google-profile` accepts `{ "email": "person@example.com" }` and returns
a normalized `GoogleAccountProfile` payload. SenderStack&apos;s browser UI reads
that response from the local bridge, then sends the normalized profile data
back to SenderStack so it can be stored with the email lookup record.

## CLI commands

The wrapper keeps the original GHunt module commands available:

- `npm run ghunt:status`
- `npm run ghunt:login -- --profile <name>`
- `npm run ghunt:email -- person@example.com --json ./out.json`
- `npm run ghunt:gaia -- 1234567890 --json ./out.json`
- `npm run ghunt:drive -- <file-id> --json ./out.json`
- `npm run ghunt:geolocate -- -b 30:86:2d:c4:29:d0 --json ./out.json`
- `npm run ghunt:spiderdal -- -u https://example.com --json ./out.json`

Use `--json -` if you want JSON written to stdout instead of a file.

## Safety notes

- This is a local/self-hosted integration, not a cloud credential proxy.
- The bridge only talks to the user&apos;s browser and SenderStack account page.
- GHunt is AGPL-licensed upstream; keep the license and attribution intact if
  you redistribute the bridge or wrapper.

If the account page reports that the browser blocked the bridge, confirm that
the bridge is still running and that the page is using the same token as the
bridge command. On a published SenderStack site, allow local-network access
when the browser prompts for it.
