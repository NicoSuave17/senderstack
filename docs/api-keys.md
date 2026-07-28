# External credentials

SenderStack's core public-record scan requires no third-party data-provider API
keys. Spider.cloud is the sole optional metered retrieval credential.

The first-party DNS, subdomain, analytics-ID, and technology-history indexes use
the existing Cloudflare D1 binding and do not add a metered external data
provider.

The application deliberately does not include functionality that depends on
paid enrichment products. Shodan, SecurityTrails, DomainTools, WhoisXML,
BuiltWith, commercial passive DNS, and paid VirusTotal/Censys capabilities are
outside the runtime.

Public services are still subject to their availability and fair-use limits.
Every integration is bounded, retries no more than once, and degrades to a
visible warning instead of failing the full domain scan.

## Spider rendered fallback

- `SPIDER_API_KEY`: optional server-side secret. When present, an authenticated
  scan whose direct homepage is classified as blocked can call
  `POST https://api.spider.cloud/v1/unblocker`.
- `SPIDER_DAILY_USER_LIMIT`: optional non-secret positive integer. Defaults to
  `10` fallback reservations per authenticated user per UTC day.

The request is fixed to one page, Chrome rendering, a 24-hour cache, no stored
Spider job data, and `max_credits_allowed = max_credits_per_page = 100`.
Spider documents 100 credits as one cent. SenderStack does not retry this
metered call. Quota is reserved before the request, so failures still consume
an application quota slot even if Spider does not charge for the failed
request.

Never place `SPIDER_API_KEY` in source, `wrangler.types.jsonc`, browser storage,
or a `NEXT_PUBLIC_*` variable. Configure it as a Sites/Worker runtime secret.
Local development may use the gitignored `.env.local`.

## GitHub OAuth

Developer accounts use a GitHub OAuth App. These are authentication
credentials, not paid enrichment credentials:

- `GITHUB_CLIENT_ID`: OAuth App client identifier.
- `GITHUB_CLIENT_SECRET`: OAuth App secret; store only as a runtime secret.
- `ADMIN_GITHUB_LOGINS`: optional comma-separated GitHub logins allowed to
  approve or dismiss catalog-learning signals.

Use separate GitHub OAuth Apps for local development and production. Register
the callback as:

```text
http://localhost:3000/api/auth/github/callback
https://your-production-host/api/auth/github/callback
```

The application requests `read:user user:email`, uses state plus PKCE, and does
not persist the GitHub access token after reading the profile.

## SenderStack API keys

Users generate SenderStack keys from `/account`. A key is shown once and has the
form `ssk_live_<id>_<secret>`. D1 stores only a SHA-256 digest, the visible key
prefix, scopes, expiry, last-used time, and revocation time.

Default SenderStack API limits are:

- 120 requests and 10 new scans per minute;
- 5,000 requests and 50 new scans per day; and
- 10 active API keys per account.

Revoked or expired keys stop authenticating immediately.
