# SenderStack

SenderStack traces a domain's SPF DNS graph, identifies known third-party email
providers, and stores a dated inventory of domains and tools. Every domain keeps
its original `added_at` value, its latest `last_checked_at` value, the current
SPF record, provider evidence, warnings, and a history of checks.

## Local development

```bash
npm ci
npm run dev
```

Open `http://localhost:3000`. The local Cloudflare runtime creates a
project-local D1 database from the `DB` binding declared in
`.openai/hosting.json`.

## Verification

```bash
npm test
```

The test suite covers domain normalization, TXT fragment decoding, SPF parsing,
recursive includes, loop handling, provider detection, the production build,
and server-rendered product metadata.

Run `npm run types` after changing Cloudflare bindings. The dedicated
`wrangler.types.jsonc` mirrors the bindings used by the Sites/Vite runtime
without replacing its deployment configuration.

## Data model

- `domains`: one durable inventory record per normalized domain.
- `tools`: the normalized provider catalog.
- `domain_tools`: current provider detections, evidence, and first/last seen
  timestamps.
- `checks`: immutable scan history with result JSON, duration, status, and
  error.

The application initializes the schema defensively at runtime and also keeps
generated Drizzle migrations under `drizzle/` for deployment.

## DNS behavior

DNS TXT queries use Cloudflare DNS-over-HTTPS from the server. Scans:

- follow `include` and `redirect` references;
- stop circular references and cap recursion and total lookups;
- warn when the SPF graph exceeds the RFC evaluation limit of 10 DNS lookups;
- retain unmapped include hostnames so the provider catalog can be expanded;
- do not erase prior active detections when a recheck fails.

Provider detections indicate that a service is authorized in SPF. They do not
prove that the service is actively sending mail.

## Health check

`GET /api/health` verifies the Worker and D1 binding and reports the number of
stored domains without exposing configuration values.
