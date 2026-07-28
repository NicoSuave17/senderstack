# SenderStack expansion phases

This plan separates independently releasable capabilities by cost, runtime, and
claim risk. A phase is complete only when its schema, capture path, query path,
interface, exports, tests, and operating documentation ship together.

## Phase 1 — First-party intelligence history

Status: implemented in the zero-cost Cloudflare Worker and D1 architecture.

- Persist positive DNS answers with TTL, source, first-seen, and last-seen.
- Maintain a cross-scan subdomain index from exact public observations.
- Maintain an analytics-ID reverse index for exact, explicitly indicative
  cross-domain correlation.
- Maintain technology first/last-seen and active/historical state.
- Append a `passive-dns` scan stage so new scans distinguish observations seen
  now from historical-only records.
- Expose bounded read-only history queries through `/api/history`.
- Include all four histories in the categorized interface and JSON/CSV exports.

This is organic first-party coverage. It does not claim to be an internet-wide
passive DNS service and it does not guess related domains.

## Phase 1.5 — Developer accounts and public API

Status: implemented and verified locally; production authentication remains
gated.

- GitHub OAuth with state, PKCE, short-lived login attempts, and no retained
  GitHub access token.
- Opaque, hashed browser sessions with 30-day expiry and server-side revocation.
- Show-once, hashed, scoped SenderStack API keys with expiry, revocation,
  last-used audit data, and D1-backed minute/daily limits.
- Private account inventory associations without duplicating the canonical
  public-intelligence record for a domain.
- Versioned staged scan and history endpoints under `/api/v1`.
- GHunt-only email lookup in the web app through a user-authenticated local
  bridge; no server-side email lookup API.
- OpenAPI 3.1 at `/openapi.json` and human documentation at `/docs`.
- A tested local stdio MCP adapter for Claude Code and Codex domain scans and
  historical queries.
- Dependency-ready execution with four concurrent stage requests and
  concurrency-safe normalized stage persistence.

The production site remains private. Public release requires configured GitHub
OAuth credentials, an admin allowlist, applied D1 migration, successful
production authentication/API verification, and explicit approval to change the
site access policy.

## Phase 1.75 — Reporting trust and completeness

Status: implemented and verified locally.

- Separate configuration findings from collection/source failures.
- Distinguish checked-empty, partial, unavailable, and not-configured sources.
- Lead domain reports with evidence-backed findings instead of unsupported
  maturity summaries.
- Expose full security posture details, DNS question/answer coverage, mail
  security fields, website/script evidence, and passive history.
- Retain structured current changes and an accumulated dated change timeline.
- Withhold removals when the source required for comparison did not complete.
- Persist normalized GHunt public Google evidence with first-seen and
  last-checked dates.
- Export complete domain and GHunt email reports as JSON and CSV.

The governing claim rules are in
[`reporting-contract.md`](reporting-contract.md).

## Phase 2 — Original fingerprint coverage and evaluation

Status (updated 2026-07-27): in progress; the first collection and catalog
expansion is implemented and verified locally.

- A shared multi-signal provider registry now expands DNS, HTML, script, header,
  cookie, metadata, and embedded-resource fingerprints without fragmenting one
  provider into multiple identities.
- Static collection now analyzes the homepage plus up to three distinct,
  high-value same-site page templates selected from public links and sitemap
  URLs.
- JavaScript analysis prioritizes entry assets, follows resolvable static and
  dynamic imports to depth two, and inspects at most 16 resources / 2 MB.
- Structured public API discovery parses HTML forms, JavaScript request calls,
  source-map source, and bounded public OpenAPI/Swagger JSON or YAML documents.
  Reports retain methods, redacted request/response shapes, provenance,
  confidence, first/last-seen dates, and first/third-party attribution.
- The report and exports retain inspected pages, JavaScript URLs, bytes, import
  count, depth, source-map count, and explicit budget-truncation state.
- Positive fixtures, hostname/token lookalike rejection, evidence-shape,
  dependency traversal, representative-page, and safety-budget tests cover the
  implemented rules.
- API discovery never submits forms, replays requests, retains literal payload
  values, or performs authenticated/introspective probing.
- Add evaluation reporting for precision, ambiguous matches, and uncatalogued
  learning signals.

The static portion of this phase remains zero-cost and Worker-compatible.

## Phase 3 — Deeper rendered-web collection

Status (updated 2026-07-28): bounded fallback implemented.

- The approved scope is an automatic fallback only after direct website access
  is classified as blocked.
- One `/v1/unblocker` page is rendered with a 24-hour cache and a hard
  100-credit ($0.01) run/page ceiling.
- Browser network output is normalized into URL templates, methods, statuses,
  content types, header names, query names, and top-level body field names.
  Raw traffic and values are discarded.
- Rendered/static provenance, checked date, cost ceiling, provider-reported
  credits, and failure/quota states appear in the report and exports.
- Production requires authentication plus a D1-backed daily user quota
  (default ten reservations).
- The integration degrades to “not inspected” without blocking other stages.

Full crawling, search, screenshots, click automation, and CDP session capture
remain gated and are not part of this implementation.

## Phase 4 — Self-hosted network and data services

Status: gated by hosting, provider policy, operating cost, and explicit scope
approval.

- TLS handshake service, authorized port/service scanner, AXFR checks, and a
  self-hosted NVD/CPE index.
- Internal authentication, queues, concurrency limits, retries, retention, and
  health checks are prerequisites.

These modules do not belong inside the Worker runtime and will not be simulated
with incomplete placeholders.
