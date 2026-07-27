# External credentials

SenderStack's zero-cost intelligence build requires no third-party data-provider
API keys.

The first-party DNS, subdomain, analytics-ID, and technology-history indexes use
the existing Cloudflare D1 binding and do not add a metered external data
provider.

The application deliberately does not include functionality that depends on
paid enrichment products. Shodan, SecurityTrails, HIBP, DomainTools,
WhoisXML, BuiltWith, commercial passive DNS, and paid VirusTotal/Censys
capabilities are outside the runtime.

Public services are still subject to their availability and fair-use limits.
Every integration is bounded, retries no more than once, and degrades to a
visible warning instead of failing the full domain scan.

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

Default limits are:

- 120 requests and 10 new scans per minute;
- 5,000 requests and 50 new scans per day; and
- 10 active API keys per account.

Revoked or expired keys stop authenticating immediately.
