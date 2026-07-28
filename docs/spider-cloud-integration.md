# Spider.cloud rendered fallback

Status: implemented 2026-07-28 under the explicitly approved cost scope.

## Trigger and scope

The `spider-render` stage runs after the direct `website` stage. It calls Spider
only when the direct response is classified as a CAPTCHA, WAF/browser
verification page, or blocking HTTP 403/429/503 response. A normally readable
page records `not-needed` and makes no paid call.

The integration is intentionally narrower than a crawl:

- one homepage;
- `POST /v1/unblocker` with Chrome rendering;
- no AI, search, crawl, link expansion, screenshot, click automation, or login;
- no automatic retry;
- 24-hour Spider cache;
- `budget: {"*": 1}`;
- `max_credits_allowed: 100`;
- `max_credits_per_page: 100`; and
- ten authenticated-user reservations per UTC day by default.

At Spider's documented conversion of 10,000 credits per dollar, the request
ceiling is $0.01 and the default per-user daily reservation ceiling is $0.10.
Actual provider-reported credits are stored when the response supplies them.

## Stored evidence

The client accepts bounded rendered HTML long enough to run SenderStack's
existing technology and static API analyzers. It also normalizes browser
network events into:

- URL templates with query values replaced by `{value}` and identifier-like
  path segments replaced by `{id}`;
- host, path, method, resource type, status, and response content type;
- request header names;
- query parameter names; and
- top-level JSON/form body field names.

The rendered HTML is not persisted as a stage field. Raw network events,
request/response bodies, header values, cookies, authorization data, query
values, and payload values are discarded. Only cookie names returned by the
rendering response may become evidence.

## Failure and reporting states

`not-needed`, `unconfigured`, `disabled`, `quota-exceeded`, `failed`, and
`recovered` are distinct outcomes. When recovery does not occur, the report
says the website was not inspected and does not present zero scripts, APIs,
pixels, or technologies as a confirmed absence. Other DNS, TLS, registration,
archive, and history stages continue.

## Runtime configuration

Set `SPIDER_API_KEY` as a server runtime secret. Optionally lower the default
with `SPIDER_DAILY_USER_LIMIT`. Production fallback calls require the scan to
have an authenticated user; localhost uses a dedicated local quota principal.
Usage reservations are stored in `spider_usage_daily`.

Relevant implementation files:

- `lib/spider/client.ts`
- `lib/spider/quota.ts`
- `lib/web/challenge.ts`
- `lib/recon/intelligence.ts`
- `lib/recon/types.ts`
