# SenderStack developer platform

This document is the operating source of truth for accounts, API keys, the
public API, and agent integrations.

## Current release state

The feature is implemented and verified locally. The existing production site
must remain owner-only until GitHub OAuth is configured and the public-release
checklist below is explicitly approved.

No paid data service is required for the core scan. GitHub OAuth is free
authentication infrastructure. Spider.cloud is the sole optional metered source
and runs only as a bounded fallback when direct website retrieval is blocked.

## Account and credential model

GitHub OAuth uses state and PKCE. Login attempts expire after ten minutes and
are deleted once consumed. SenderStack reads the GitHub profile and primary
verified email, then discards the GitHub access token.

Browser sessions are random 32-byte opaque tokens. Only the SHA-256 digest is
stored in D1. Cookies are `HttpOnly`, `SameSite=Lax`, scoped to `/`, marked
`Secure` on HTTPS, expire after 30 days, and can be revoked server-side.

SenderStack API keys:

- use `ssk_live_<12-character id>_<43-character secret>`;
- are shown once;
- store only a SHA-256 digest;
- carry `history:read`, `scans:read`, and `scans:write` scopes;
- support per-key expiry, last-used time, and revocation; and
- are rejected immediately after expiry or revocation.

State-changing browser requests require an exact same-origin `Origin` header.

## Data ownership

Domain intelligence is canonical and shared: the same publicly observable
domain does not need duplicate DNS, technology, or history rows for every
account.

`user_domains` records which accounts requested a domain. Production browser
inventory queries use this association so a user sees only domains attached to
their account. API scan status also verifies scan ownership and returns `404`
for another account's identifier.

Learning-queue reads and reviews require a GitHub login listed in
`ADMIN_GITHUB_LOGINS`. Anonymous localhost access remains available for local
development only.

## API contract

The public API is versioned under `/api/v1`:

- `POST /api/v1/scans`
- `GET /api/v1/scans/{scanId}`
- `POST /api/v1/scans/{scanId}/stages/{stage}`
- `POST /api/v1/url-crawls`
- `GET /api/v1/url-crawls/{crawlId}`
- `POST /api/v1/url-crawls/{crawlId}/advance`
- `GET /api/v1/history`

Authentication is `Authorization: Bearer <SenderStack API key>`.

`POST /api/v1/scans` accepts a public domain or URL. An email-shaped value is a
client error and is rejected with HTTP `400`. Email lookup is GHunt-only and
runs in the web app through the user&apos;s authenticated local bridge; there is no
server-side email lookup endpoint. The browser&apos;s combined entry form performs
this handoff automatically so an email address cannot silently become a company
domain scan.

Cloudflare Workers allow a bounded number of external subrequests per
invocation, so a scan is intentionally staged. The create call completes
`foundation`; status responses return `readyStages`; clients may run at most
four ready stages concurrently. The server rejects a stage until all of its
declared evidence dependencies are complete.

Every successful domain stage response contains the scan&apos;s latest status,
`readyStages`, progress, and completed result when finalization occurred.
Clients should consume that response directly instead of requiring a redundant
status read.

Deep URL inventory is intentionally separate from the normal domain scan. A
client creates or resumes a crawl with `POST /api/v1/url-crawls`, advances one
bounded batch at a time, and reads the accumulated inventory by crawl ID. The
default run verifies at most 500 pages to depth 6; the hard limits are 1,000
verified pages, depth 12, 50 sitemap documents, and 5,000 discovered
candidates. The crawler uses direct public HTTPS only, follows robots rules,
does not execute JavaScript or submit forms, and never spends Spider credits.

URL records include state, HTTP status, title, content type, redirect or
canonical destination, source provenance, crawl depth, first-seen,
last-seen, and last-checked dates. External redirect query values and sensitive
same-site query values are not stored. A completed crawl means the known public
frontier was exhausted within the declared limits; it is not a claim that
private, unlinked, or undisclosed paths do not exist.

Default per-key limits:

- 120 requests per minute;
- 10 new scans per minute;
- 5,000 requests per UTC day; and
- 50 new scans per UTC day.

Rate-limited responses use HTTP `429` and include `Retry-After`.

The human guide is `/docs`. The OpenAPI 3.1 document is `/openapi.json`.

## Agent integrations

`integrations/mcp/server.mjs` is a local stdio MCP server built with the
official TypeScript SDK. It exposes:

- `scan_domain`: creates and fully orchestrates a staged scan;
- `get_scan`: reads an account-owned scan; and
- `inventory_urls`: creates or resumes a deep URL crawl and advances it until
  completion, its page limit, or the caller&apos;s timeout;
- `query_history`: queries first-party history.

The adapter reads `SENDERSTACK_API_KEY` and `SENDERSTACK_URL` from its process
environment. It keeps the credential local and retries bounded `429` responses
using `Retry-After`.

GHunt email lookup runs through the local bridge described in
[`docs/ghunt-cli.md`](ghunt-cli.md). The user saves the local bridge URL and
pairing token in the SenderStack account page, the browser reads the bridge
directly, and SenderStack stores only the normalized GHunt result.

## Runtime configuration

Required for GitHub sign-in:

```text
GITHUB_CLIENT_ID
GITHUB_CLIENT_SECRET
```

Optional administrative allowlist:

```text
ADMIN_GITHUB_LOGINS=github-login-one,github-login-two
```

Optional, metered blocked-page fallback:

```text
SPIDER_API_KEY
SPIDER_DAILY_USER_LIMIT=10
```

`SPIDER_API_KEY` is a server runtime secret. It enables one cost-capped rendered
page only when direct website access is blocked. See
[`spider-cloud-integration.md`](spider-cloud-integration.md).

Use separate OAuth Apps for local and production environments. Callback URLs:

```text
http://localhost:3000/api/auth/github/callback
https://your-production-host/api/auth/github/callback
```

Never commit the GitHub client secret or generated SenderStack API keys.

## Public-release checklist

1. Create the production GitHub OAuth App with the exact production callback.
2. Add `GITHUB_CLIENT_ID`, secret `GITHUB_CLIENT_SECRET`, and
   `ADMIN_GITHUB_LOGINS` to the production runtime. If rendered fallback is
   enabled, add secret `SPIDER_API_KEY` and confirm the daily limit.
3. Apply pending D1 migrations through
   `drizzle/0009_cloudy_jean_grey.sql`.
4. Run the production build and migration verification.
5. Confirm GitHub sign-in, sign-out, key creation, key revocation, and account
   inventory isolation in production.
6. Run one authenticated production domain scan, one deep URL crawl, one email
   lookup, and one history query. Confirm the URL report exposes its limits and
   dates, and that external redirect URLs contain no literal query values.
   Confirm the email report names the sources actually checked.
7. Confirm `/docs`, `/openapi.json`, `/api/health`, and the browser console.
8. Obtain explicit approval before changing the Sites access policy from
   owner-only to public.

If any check fails, keep production private and fix the root cause before
release.
