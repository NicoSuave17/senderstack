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

## Phase 2 — Original fingerprint coverage and evaluation

Status: not started.

- Expand original DNS, HTML, script, header, cookie, and metadata fingerprints.
- Add positive fixtures, hostname/token lookalike rejection, and evidence-shape
  tests for every rule.
- Add evaluation reporting for precision, ambiguous matches, and uncatalogued
  learning signals.

This phase remains zero-cost and Worker-compatible.

## Phase 3 — Deeper rendered-web collection

Status: gated.

- Add JavaScript-rendered HTML and bounded network evidence only after a
  specific Spider.cloud operating budget is approved.
- Keep every rendered signal separate from static HTML evidence.
- Degrade cleanly when the integration is disabled or unavailable.

No Spider.cloud calls or required credentials are included in Phase 1.

## Phase 4 — Self-hosted network and data services

Status: gated by hosting, provider policy, operating cost, and explicit scope
approval.

- TLS handshake service, authorized port/service scanner, AXFR checks, and a
  self-hosted NVD/CPE index.
- Internal authentication, queues, concurrency limits, retries, retention, and
  health checks are prerequisites.

These modules do not belong inside the Worker runtime and will not be simulated
with incomplete placeholders.
