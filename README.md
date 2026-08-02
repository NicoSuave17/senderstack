# SenderStack

SenderStack turns a public domain into a dated, evidence-backed inventory of
technology, infrastructure, security posture, and business signals. Its core
scan uses free public records. When direct website access is blocked, an
explicitly configured Spider.cloud key can recover one rendered page under a
hard one-cent ceiling; the rest of the scan remains available without it.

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
  dependency traversal, provider endpoint, SDK-configuration detection, and
  structured public API methods/payload shapes from forms, JavaScript,
  source maps, and public OpenAPI/Swagger documents;
- an automatic, one-page Spider.cloud fallback for direct 403/CAPTCHA/browser
  challenges, including normalized rendered network requests, API request
  shapes, and technology signals without retaining traffic or secret values;
- public Wayback history, exact package-registry associations, and NVD leads for
  observed software versions;
- a separate free deep URL inventory that combines same-site links, standard and
  declared sitemaps/feeds, JavaScript imports and static routes, framework and
  web-app manifests, public source maps, service workers, prior crawls, and
  bounded Wayback/Common Crawl evidence; verifies page candidates over HTTPS;
  and stores page, API-endpoint, and dynamic-route evidence with provenance,
  crawl depth, SenderStack dates, and separate archive-capture dates;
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

The Website & History section includes a collapsible public API surface. Each
operation can show its method, protocol, first/third-party classification,
redacted request and response field shapes, authentication hints, source
location, confidence, and first/last-seen dates. SenderStack stores field names
and types, never literal payload values, credentials, cookies, or examples.

That section also contains the user-triggered deep URL inventory. It groups
confirmed live pages, redirects, protected or blocked paths, archive-only
paths, unverified pages, dynamic route patterns, API endpoint evidence, and
missing or failed checks. Each record explains how it was found; coverage shows
the number of scripts, manifests, feeds, sitemaps, and archive queries processed.
It is resumable and exportable as complete JSON or CSV. “Known sources
exhausted” means the crawl processed its discovered frontier within the shown
page and depth limits; it is not a claim that hidden routes do not exist.

Provider evidence can also include structured public configuration details. For
example, a PostHog bundle finding can show observed collection hosts, capture
settings, profile mode, persistence, consent context, and redacted public-key
presence without exposing the key.

Each domain can be exported as complete JSON or a flattened CSV with category,
status, severity, confidence, source, query, meaning, first-seen, last-seen,
checked-at, and raw metadata columns. The inventory toolbar also exports every
saved domain as one complete JSON file.

When website access is blocked, the report distinguishes “not inspected” from
an observed absence. It shows whether Spider recovered the page, the direct
status/challenge, checked time, request count, 24-hour cache policy, 100-credit
per-scan ceiling, and any provider-reported credit use.

Email lookup is GHunt-only. It requires the user&apos;s authenticated local GHunt
bridge and returns a dated Google identity report with Gaia ID, account type,
activated services, Maps contribution counts, Calendar exposure, Play Games
evidence, and complete GHunt-only JSON/CSV exports. Google credentials never
leave the user&apos;s device.

## Local development

```bash
npm ci
npm run dev
```

Open `http://localhost:3000`. The local Cloudflare runtime creates a
project-local D1 database from the `DB` binding in `.openai/hosting.json`.
Scanning remains available without authentication on localhost. GitHub sign-in
is optional locally and required before a public production release.
The required local GHunt bridge for email lookup is documented in
[`docs/ghunt-cli.md`](docs/ghunt-cli.md) and paired from the account page.

## Verification

```bash
npm test
npm run lint
npm run types
```

Tests cover parsing, recursive SPF limits, staged reconnaissance, public-source
fixtures, hostname-boundary rejection, evidence shape, private-network blocking,
500-label coverage, website fingerprints, challenge-page suppression,
cost-capped Spider construction, network-value redaction, nested sitemap and
robots behavior, missing-robots fallback, redirects, soft-404s, JavaScript and
source-map routes, framework/web-app manifests, RSS/Atom/JSON feeds, bounded
Wayback/Common Crawl parsing, JSON/CSV export completeness and escaping, account
cryptography, dependency-aware stage scheduling, the OpenAPI contract, an MCP
protocol handshake, production build output, and product metadata.

## Why scans are staged

Cloudflare Workers Free allows 50 external subrequests per invocation.
SenderStack therefore runs 45 bounded, resumable stages:

1. the original eight DNS, mail, service, and website stages plus one
   blocked-page-only Spider rendered fallback;
2. one Certificate Transparency stage;
3. twenty-two DNS-discovery stages, each resolving at most 23 labels with A and
   AAAA questions (CNAME chains are parsed from those answers);
4. ASN, TLS, deep-web, two path, public API-schema, JavaScript, Wayback,
   package, RDAP, and CVE stages; and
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
address instead of silently scanning only the part after `@`. Email lookup is
available only in the web app because GHunt must run through the user&apos;s
authenticated local bridge. The browser&apos;s combined entry form detects a plain
email address and hands it to that GHunt workflow automatically.

Run the returned `readyStages` with up to four concurrent calls, then read the
result:

```text
POST /api/v1/scans/{scanId}/stages/{stage}
GET  /api/v1/scans/{scanId}
```

`GET /api/v1/history` queries the first-party domain, hostname, analytics-ID,
technology, and saved change indexes.

Deep URL inventory is a separate resumable API flow after the normal domain
scan has attached the domain to the account:

```text
POST /api/v1/url-crawls
POST /api/v1/url-crawls/{crawlId}/advance
GET  /api/v1/url-crawls/{crawlId}
```

The crawl uses public read-only requests and no paid provider. When robots.txt
is missing, empty rules allow the remaining public discovery sources to
continue. Page candidates are verified when budget remains; API endpoints and
dynamic route templates found in public client code are stored as unverified
evidence and are never called. Public-archive capture dates remain distinct
from the dates SenderStack first added and last checked a path.

The included stdio MCP adapter at `integrations/mcp/server.mjs` exposes
`scan_domain`, `get_scan`, `inventory_urls`, and `query_history` to Claude Code
and Codex. GHunt email lookup remains device-local in the browser.

The browser routes remain anonymous only on localhost. In production, GitHub
sessions are required and inventory is filtered through `user_domains`.
Learning-queue review additionally requires a GitHub login listed in
`ADMIN_GITHUB_LOGINS`. Only approved fingerprints are applied to future scans.

## Durable data

- `domains`, `tools`, `domain_tools`: current dated inventory.
- `checks`, `domain_changes`: immutable scan history and comparisons.
- `recon_scans`, `recon_scan_stages`: attributed scans and normalized,
  concurrency-safe stage state.
- `ghunt_email_lookups`, `ghunt_email_profiles`: GHunt-only lookup history,
  normalized public Google profile evidence, and first/last-seen dates.
- `users`, `oauth_login_attempts`, `user_sessions`: GitHub identities, PKCE
  login attempts, and revocable hashed sessions.
- `api_keys`, `api_usage_daily`, `api_rate_windows`: hashed API credentials and
  bounded usage accounting.
- `spider_usage_daily`: per-authenticated-user daily rendered-fallback usage
  and reserved-credit accounting.
- `url_crawl_sessions`, `url_crawl_frontier`, `domain_urls`: account-attributed
  resumable URL discovery, bounded frontier state, and dated path evidence.
- `user_domains`: private account-to-domain inventory associations.
- `ct_subdomains`, `domain_asns`, `domain_certificates`, `domain_whois`:
  structured public-intelligence records.
- `fingerprint_observations`, `domain_fingerprint_observations`: ranked,
  evidence-preserving catalog-learning data, including retained automatically
  resolved observations and their associated domains.

Runtime initialization is defensive and Drizzle migrations are stored under
`drizzle/`.

## Cost and source policy

No paid data-enrichment provider is required. GitHub OAuth client credentials
enable developer accounts, and email lookup uses the user-authenticated local
GHunt installation. Spider.cloud is the only metered integration: it is called
automatically only when direct website retrieval is classified as blocked and
only when `SPIDER_API_KEY` is configured.

Each fallback is limited to one rendered page, a 24-hour cache, and 100 credits
for the run and page (100 credits = $0.01). It is not retried. Production calls
require an authenticated user and default to ten fallback reservations per
user per UTC day; `SPIDER_DAILY_USER_LIMIT` can lower that bound. Missing,
failed, or quota-blocked Spider coverage is reported as not inspected, never as
zero technologies or APIs.

Paid-source integrations such as Shodan, SecurityTrails, DomainTools, WhoisXML,
BuiltWith, and commercial passive DNS are intentionally absent. See
[`docs/detection-coverage.md`](docs/detection-coverage.md) for claim strengths,
limits, and the rule-promotion policy. Account and release configuration is in
[`docs/public-api.md`](docs/public-api.md).

## Health

`GET /api/health` verifies the Worker and D1 binding without exposing
configuration values.
