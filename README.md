# SenderStack

SenderStack turns a public domain into a dated, evidence-backed inventory of
technology, infrastructure, security posture, and business signals. It uses
free public records only; no paid enrichment provider or API key is required.

## Coverage

The scanner combines:

- root DNS, recursive SPF, DMARC, common DKIM, DNSSEC, CAA, SRV, TLSA,
  HTTPS/SVCB, NAPTR, and provider fingerprints;
- 100+ curated service-owner probes plus a 500-label A/AAAA/CNAME discovery
  wordlist;
- Certificate Transparency names and issuance history from crt.sh;
- public ASN, prefix, network, and domain-registration data from RIPE Stat and
  RDAP;
- HTTPS reachability, HSTS/preload, cache-only SSL Labs data, security headers,
  passive WAF signals, cookies, metadata, JSON-LD, robots, sitemap, favicon,
  public paths, APIs, a homepage plus three representative same-site page
  templates, and up to sixteen bounded JavaScript resources with two-level
  dependency traversal, provider endpoint, and SDK-configuration detection;
- public Wayback history, exact package-registry associations, and NVD leads for
  observed software versions;
- composite email/web/DNS/TLS/exposure grades, business-profile inference,
  infrastructure maturity, and scan-to-scan change detection; and
- a durable learning queue for unknown DNS, script, header, and cookie
  fingerprints, with automatic reconciliation when the built-in catalog learns
  an observation.

Every claim keeps the exact evidence that produced it. Unknown observations are
stored for catalog improvement rather than mislabeled as a provider.
Collection failures and optional sources that are not configured are reported
separately from confirmed configuration findings and confirmed absence.

## Intelligence interface and exports

Each saved domain starts with a compact summary of technologies, tracking,
public exposure leads, subdomains, and scan freshness. Detailed evidence is
separated into eight single-open categories:

- Technologies
- Tracking & Pixels
- Exposure & Security
- Subdomains & Certificates
- Email & DNS
- Website & History
- Infrastructure & Registration
- Changes & Scan Context

Every category explains what the data means, why it matters, the evidence
source, and the dates available for the finding. Raw DNS records and long value
lists stay behind nested disclosures so they do not overwhelm the result.
Public-path and CVE correlations are explicitly presented as review leads, not
confirmed vulnerabilities.

Provider evidence can also include structured public configuration details. For
example, a PostHog bundle finding can show observed collection hosts, capture
settings, profile mode, persistence, consent context, and redacted public-key
presence without exposing the key.

Each domain can be exported as complete JSON or a flattened CSV with category,
status, severity, confidence, source, query, meaning, first-seen, last-seen,
checked-at, and raw metadata columns. The inventory toolbar also exports every
saved domain as one complete JSON file.

Email exposure lookups have their own saved-report view, source-by-source
coverage, breach and paste detail, first/last checked dates, and complete
JSON/CSV exports. Before a lookup runs, SenderStack discloses that the full
address is sent to the named public lookup sources. It never sends a message to
the address.

## Local development

```bash
npm ci
npm run dev
```

Open `http://localhost:3000`. The local Cloudflare runtime creates a
project-local D1 database from the `DB` binding in `.openai/hosting.json`.
Scanning remains available without authentication on localhost. GitHub sign-in
is optional locally and required before a public production release.
Optional Google-profile enrichment through a local GHunt bridge is documented
in [`docs/ghunt-cli.md`](docs/ghunt-cli.md) and paired from the account page.

## Verification

```bash
npm test
npm run lint
npm run types
```

Tests cover parsing, recursive SPF limits, staged reconnaissance, public-source
fixtures, hostname-boundary rejection, evidence shape, private-network blocking,
500-label coverage, website fingerprints, JSON/CSV export completeness and
escaping, account cryptography, dependency-aware stage scheduling, the OpenAPI
contract, an MCP protocol handshake, production build output, and product
metadata.

## Why scans are staged

Cloudflare Workers Free allows 50 external subrequests per invocation.
SenderStack therefore runs 43 bounded, resumable stages:

1. the original eight DNS, mail, service, and website stages;
2. one Certificate Transparency stage;
3. twenty-two DNS-discovery stages, each resolving at most 23 labels with A and
   AAAA questions (CNAME chains are parsed from those answers);
4. ASN, TLS, deep-web, two path, JavaScript, Wayback, package, RDAP, and CVE
   stages; and
5. one no-network learning stage and one first-party history stage.

Each stage is idempotent, stores partial state in `recon_scan_stages`, and stays
below 46 DNS questions with at most six concurrent resolver connections. Public
intelligence stages share a 48-subrequest guard across DNS safety resolution,
redirects, and HTTPS fetches, reserving headroom below the platform ceiling.
Independent dependency-ready stages run with a maximum of four requests in
flight; dependent stages are rejected until their evidence prerequisites
finish. Durable inventory updates only after full coverage.

## API

The authenticated public API is versioned under `/api/v1` and documented at
`/docs`; the machine-readable OpenAPI 3.1 contract is `/openapi.json`.
Generate a revocable key after GitHub sign-in at `/account`.

Create a scan:

```bash
curl -X POST "$SENDERSTACK_URL/api/v1/scans" \
  -H "Authorization: Bearer $SENDERSTACK_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"domain":"example.com"}'
```

The domain-scan endpoint accepts a public domain or URL. It rejects an email
address instead of silently scanning only the part after `@`; email addresses
belong in `POST /api/v1/email-lookups`. The browser's combined entry form
detects a plain email address and hands it to the Email lookup workflow
automatically.

Run the returned `readyStages` with up to four concurrent calls, then read the
result:

```text
POST /api/v1/scans/{scanId}/stages/{stage}
GET  /api/v1/scans/{scanId}
```

`GET /api/v1/history` queries the first-party domain, hostname, analytics-ID,
technology, and saved change indexes. Email lookup clients use the same staged
pattern:

```text
POST /api/v1/email-lookups
POST /api/v1/email-lookups/{scanId}/stages/{stage}
GET  /api/v1/email-lookups/{scanId}
```

The included stdio MCP adapter at `integrations/mcp/server.mjs` exposes
`scan_domain`, `get_scan`, `lookup_email`, and `query_history` to Claude Code
and Codex.

The browser routes remain anonymous only on localhost. In production, GitHub
sessions are required and inventory is filtered through `user_domains`.
Learning-queue review additionally requires a GitHub login listed in
`ADMIN_GITHUB_LOGINS`. Only approved fingerprints are applied to future scans.

## Durable data

- `domains`, `tools`, `domain_tools`: current dated inventory.
- `checks`, `domain_changes`: immutable scan history and comparisons.
- `recon_scans`, `recon_scan_stages`: attributed scans and normalized,
  concurrency-safe stage state.
- `email_lookups`, `email_lookup_stages`, `email_breach_records`,
  `email_account_enum`, `email_google_profiles`: account-owned email lookup
  sessions, normalized findings, and dated saved reports.
- `users`, `oauth_login_attempts`, `user_sessions`: GitHub identities, PKCE
  login attempts, and revocable hashed sessions.
- `api_keys`, `api_usage_daily`, `api_rate_windows`: hashed API credentials and
  bounded usage accounting.
- `user_domains`: private account-to-domain inventory associations.
- `ct_subdomains`, `domain_asns`, `domain_certificates`, `domain_whois`:
  structured public-intelligence records.
- `fingerprint_observations`, `domain_fingerprint_observations`: ranked,
  evidence-preserving catalog-learning data, including retained automatically
  resolved observations and their associated domains.

Runtime initialization is defensive and Drizzle migrations are stored under
`drizzle/`.

## Cost and source policy

No paid enrichment or third-party data API keys are needed. GitHub OAuth client
credentials are required only to enable developer accounts. Email breach
coverage uses the public HIBP web lookup on a best-effort basis and labels the
stage unavailable if the source rejects or rate-limits the request. Optional
IntelX, account-enumeration, and Google-profile backends remain disabled unless
explicitly configured; their absence cannot be reported as a clean result.
Paid-source integrations such as Shodan, SecurityTrails, DomainTools, WhoisXML,
BuiltWith, and commercial passive DNS are intentionally absent. See
[`docs/detection-coverage.md`](docs/detection-coverage.md) for claim strengths,
limits, and the rule-promotion policy. Account and release configuration is in
[`docs/public-api.md`](docs/public-api.md).

## Health

`GET /api/health` verifies the Worker and D1 binding without exposing
configuration values.
