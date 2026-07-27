# SenderStack

SenderStack takes a public domain and builds a dated, evidence-backed technology
inventory using public DNS plus a bounded fetch of the website's initial HTML.

The scanner covers:

- inbound email routing from MX;
- recursive SPF includes and redirects;
- DMARC policy, common DKIM selectors, MTA-STS, TLS-RPT, BIMI, and TLSA;
- DNS provider, certificate authority, DNSSEC, and SOA posture;
- A/AAAA network ranges, HTTPS/SVCB, NAPTR, and common SRV services;
- TXT ownership-verification fingerprints; and
- 100+ curated subdomain CNAME probes across hosting, support, analytics,
  ecommerce, collaboration, recruiting, documentation, and communications;
- external script sources and inline pixel/SDK initialization signatures;
- iframe, image, form, stylesheet, and other embedded-resource URLs; and
- product-specific markup plus a restricted set of non-sensitive response
  headers.

Every domain retains its original `added_at`, latest `last_checked_at`, immutable
scan history, active technologies, evidence, and per-technology
`first_seen_at`/`last_seen_at` timestamps.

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

The suite covers input normalization, DNS JSON decoding, SPF parsing and
recursion, loop and lookup-limit handling, staged reconnaissance, website
fingerprints, private-network blocking, bounded redirects, false-positive
rejection, DMARC/DKIM/DNSSEC assembly, the production build, and rendered
product metadata.

Run `npm run types` after changing Cloudflare bindings. The dedicated
`wrangler.types.jsonc` mirrors the bindings used by the Sites/Vite runtime.

## Why scans are staged

A comprehensive scan needs more DNS questions than a Cloudflare Workers Free
invocation's 50 external-subrequest limit. One UI action therefore runs eight
ordered API requests:

1. core/root DNS;
2. recursive SPF;
3. mail and transport security;
4. four bounded CNAME-probe groups; and
5. one bounded public-website HTML scan.

Partial results are stored in `recon_scans`. A domain's durable inventory and
check history are updated only after every stage completes. Each stage is
idempotent and limited to at most 46 DNS questions with no more than six
simultaneous resolver connections.

## API

`POST /api/recon` and `POST /api/domains` accept the same staged contract.

Start a scan:

```json
{"domain":"example.com","stage":"foundation"}
```

The response contains `scanId`, `progress`, and `nextStage`. Send the next
request with all three domain/session fields:

```json
{
  "domain":"example.com",
  "scanId":"<returned scanId>",
  "stage":"spf"
}
```

Continue until `complete` is `true`. The final response includes the saved
domain inventory item and the full schema-version-3 reconnaissance report.
`GET /api/recon?scanId=...` returns session status and the final structured
result when complete.

## Data model

- `domains`: one durable inventory record per normalized domain.
- `tools`: normalized technology catalog metadata.
- `domain_tools`: active detections, evidence, and first/last-seen timestamps.
- `checks`: immutable completed-scan history.
- `recon_scans`: resumable, short-lived staged-scan state.

The application initializes the schema defensively at runtime and keeps Drizzle
migrations under `drizzle/`.

## Detection semantics

Each detection includes:

- signal (`mx`, `spf`, `txt`, `cname`, `ns`, `caa`, `ip`, `dkim`, `srv`,
  `script-src`, `inline-script`, `embedded-resource`, `markup`, or `header`);
- record type and exact query;
- matched fingerprint and public DNS value;
- a plain-language meaning; and
- confidence (`confirmed`, `strong`, or `indicative`).

Verification records show that a domain was configured with a service at some
point; they do not prove present-day activity. The website stage analyzes only
the initial HTML response: scripts or pixels created later by executing
JavaScript are outside its coverage. A shared CDN IP range identifies the
network serving the DNS address, not the origin host. See
[`docs/detection-coverage.md`](docs/detection-coverage.md) for the catalog policy
and known limits.

## Health check

`GET /api/health` verifies the Worker and D1 binding and reports the stored
domain count without exposing configuration values.
