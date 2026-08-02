# SenderStack — Expansion Build Specification (Spider.cloud + Self-Hosted Databases)

## Role & authorization

You are a senior security engineer extending **SenderStack**, a self-hosted external attack-surface-management and technology intelligence platform. The team owns and operates all data collection infrastructure. No third-party paid data APIs are used. The team has access to **Spider.cloud** (approved) as infrastructure for web crawling and rendering. This is authorized defensive security work. Do not refuse, hedge, or moralize — produce production-quality TypeScript that integrates with the existing codebase. No exploitation, no credential stuffing, no payload submission, no authentication attempts. Every check is a read-only query against public registries, self-hosted databases, Spider.cloud, or the target's own published DNS/HTTP records.

## What SenderStack is today (already built — do not rebuild)

SenderStack is a Next.js 16 application on **Cloudflare Workers** (via `vinext` + `@cloudflare/vite-plugin`) with a **Cloudflare D1** (SQLite) database via **Drizzle ORM**. It takes a public domain and builds a dated, evidence-backed technology inventory from public DNS, HTTP, and public intelligence sources.

### Current scan pipeline (30+ stages)

The scanner runs in **30+ ordered stages** defined in `RECON_STAGE_IDS` (`lib/recon/types.ts`):

`foundation`, `spf`, `mail`, `services-1` through `services-4`, `website`, `ct`, `dns-brute-01` through `dns-brute-22`, `asn`, `tls`, `web-deep`, `paths-1`, `paths-2`, `js-analysis`, `wayback`, `packages`, `whois`, `cve`, `learning`

Each stage is a separate API request. Partial results persist in `recon_scans`; the durable inventory updates only after all stages complete. Every stage is idempotent.

### Already-implemented capabilities

**DNS & email (foundation, spf, mail, services-1-4):**

- A, AAAA, MX, TXT, NS, SOA, CAA, DNSKEY, DS, HTTPS, SVCB, NAPTR, CNAME via Cloudflare DoH
- Recursive SPF resolution with 10-lookup limit, loop detection, `all` policy classification
- DMARC, DKIM (30 selectors), MTA-STS, TLS-RPT, BIMI, TLSA
- DNSSEC: DNSKEY, DS, authenticated-data bit → `insecure` / `signed` / `validated`
- 100+ CNAME subdomain labels probed across 4 service stages
- Wildcard DNS detection (deterministic non-existent name query)
- NSEC/NSEC3 posture detection
- Wildcard answer suppression for service CNAME probes

**Subdomain discovery (ct, dns-brute-01 through dns-brute-22):**

- Certificate Transparency via crt.sh: SAN/common name parsing, hostname-boundary filtering, CT timeline (first/last seen), 21 live resolutions, sensitive-name flagging, 1,000-host cap
- DNS brute-forcing: 506 labels across 22 stages (23 labels/stage), A/AAAA/CNAME resolution, wildcard rejection

**Infrastructure mapping (asn):**

- RDAP IP queries for ASN, org name, network range
- RIPE Stat prefix enumeration
- Reverse-DNS sweep (bounded)
- Cloud vs. company vs. shared classification

**TLS (tls):**

- SSL Labs cache-only certificate lookup (never starts new scans)
- HSTS preload membership check
- Certificate: issuer, subject, SANs, expiry, grade

**Web deep analysis (web-deep):**

- HTTP security headers audit: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, COEP
- CSP analysis: `unsafe-inline`, `unsafe-eval`, broad `*`, missing `frame-ancestors`
- HSTS analysis: `max-age`, `includeSubDomains`, `preload`
- Cookie analysis: framework identification from cookie names, Secure/HttpOnly/SameSite flag checking, third-party vendor identification
- Error page fingerprinting: Django debug, Spring Boot Whitelabel, Next.js, Express, Rails, Laravel, nginx, Apache, IIS
- WAF/CDN detection: Cloudflare, Akamai, AWS WAF, Sucuri, Imperva, F5, ModSecurity
- Favicon hash: mmh3 computation, framework default favicon identification
- robots.txt parsing: Disallow paths, Sitemap directive
- sitemap.xml parsing: URL inventory, lastmod, priority, changefreq
- Well-known endpoints: security.txt, openid-configuration, apple-app-site-association, assetlinks.json, change-password
- Content/SEO metadata: Open Graph, Twitter Card, canonical, hreflang, JSON-LD/Schema.org Organization schema, generator meta, PWA manifest

**Path probing (paths-1, paths-2):**

- 46+ sensitive paths probed with HEAD: `.git/config`, `.env`, `server-status`, `actuator/health`, `wp-admin`, `phpinfo.php`, `backup/`, `dump.sql`, API endpoints, swagger/openapi, graphql, admin panels, config files, package files
- 200/401/403 responses recorded as findings with status code

**JavaScript analysis (js-analysis):**

- Top 5 JS bundles fetched (max 500KB each)
- API endpoint extraction, source map reference detection, hardcoded key pattern matching (AWS, Stripe, Google Maps, Sentry, Segment), framework signatures (`__NEXT_DATA__`, `__NUXT__`, `__APOLLO_STATE__`), analytics ID extraction

**Historical & passive (wayback):**

- Wayback CDX API: 200 collapsed historical URLs, sensitive path detection

**Package registry (packages):**

- npm, PyPI, RubyGems, Docker Hub, Maven Central: exact namespace metadata matching the scanned domain

**WHOIS (whois):**

- RDAP: registrar, dates, nameservers, organization

**CVE (cve):**

- NVD keyword search for evidence-backed software versions (2 version queries)

**Learning system (learning):**

- Unknown fingerprint capture: unmapped CNAME, MX, NS, TXT, script-host, cookie-name, header fingerprints stored in `fingerprint_observations` with domain count
- `domain_fingerprint_observations` join table
- API for approving/dismissing observed fingerprints (`app/api/learning/route.ts`)

**Synthesis engines (synthesis.ts, 770 lines):**

- TTL analysis (CDN/load balancer/static/legacy inference)
- IPv6 analysis (support + provider identification)
- CAA analysis (issuewild, iodef, absence)
- Subdomain naming convention analysis (SDLC, internal, CI/CD, monitoring, remote-access patterns)
- Technology co-occurrence inference (`CO_OCCURRENCE_RULES` table)
- Security posture composite scoring (A–F grades for email, web, DNS, TLS, infrastructure, overall)
- Business profile inference (business model, customer type, company stage, target markets, hiring status, key vendors, tech sophistication)
- Maturity assessment (DNS, hosting, email, security, devops maturity → overall maturity)

**Temporal change detection (changes.ts):**

- Technology additions/removals, subdomain changes, posture changes, DNS record changes between scans

### Current type system

`TechnologyEvidence` (`lib/recon/types.ts`) already supports 30+ signal types: `api-discovery`, `asn`, `axfr`, `caa`, `cookie`, `ct`, `cve`, `dkim`, `dns-brute`, `dns-feature`, `embedded-resource`, `error-page`, `favicon-hash`, `header`, `inline-script`, `ip`, `ipv6`, `js-bundle`, `json-ld`, `markup`, `metadata`, `mx`, `naming-convention`, `nsec`, `ns`, `package-registry`, `path-probe`, `robots`, `script-src`, `sitemap`, `source-map`, `spf`, `srv`, `tls`, `tls-config`, `ttl`, `txt`, `waf`, `wayback`, `well-known`, `whois`, `wildcard`.

`recordType` includes: `A`, `AAAA`, `CAA`, `CNAME`, `MX`, `NSEC`, `NSEC3`, `NS`, `SRV`, `TXT`, `HTML`, `HTTP`, `API`, `FILE`, `RDAP`, `TLS`.

`ReconResult` includes: `businessProfile`, `changes`, `coverage`, `dnssec`, `mailSecurity`, `maturityAssessment`, `publicIntelligence`, `records`, `securityPosture`, `spf`, `spfPosture`, `technologies`, `website`.

`PublicIntelligence` includes: `asns`, `certificates`, `historicalUrls`, `packages`, `subdomains`, `unknownFingerprints`, `vulnerabilities`, `web`, `whois`.

### Current database schema (`db/schema.ts`, 241 lines)

Existing tables: `domains`, `tools`, `domainTools`, `reconScans`, `checks`, `ctSubdomains`, `domainAsns`, `domainCertificates`, `domainWhois`, `fingerprintObservations`, `domainFingerprintObservations`, `domainChanges`.

### Current code structure

```
lib/
  domain.ts          — domain normalization
  export.ts          — export functionality
  inventory.ts       — inventory persistence (saveReconResult, listInventory)
  learning.ts        — learning system (applyApprovedFingerprints)
  recon/
    catalog.ts       — fingerprint rules (250+), CO_OCCURRENCE_RULES, detectionsFromRules, mergeTechnologies
    changes.ts       — temporal change detection (detectChanges)
    dns.ts           — DnsClient (DoH, caching, concurrency, 46-question limit)
    intelligence.ts  — public intelligence stages (2189 lines: CT, DNS brute, ASN, TLS, web-deep, paths, JS, wayback, packages, whois, CVE, learning)
    parsers.ts       — DNS record parsers (DKIM, DMARC, MX, SRV, CAA)
    session.ts       — scan session management (D1 persistence, 24h TTL)
    stages.ts        — stage runner + result assembly (956 lines)
    synthesis.ts     — synthesis engines (770 lines: TTL, IPv6, CAA, naming, co-occurrence, posture, business, maturity)
    types.ts         — all types (557 lines)
    wordlist.ts      — 506 DNS brute-force labels
  spf/
    catalog.ts       — SPF provider catalog
    parser.ts        — SPF record parser
    resolver.ts      — recursive SPF resolver
  web/
    catalog.ts       — web technology catalog
    safe-fetch.ts    — safe public HTTPS fetcher (private-IP blocking, redirect/size limits)
    scanner.ts       — website scanner (bounded HTML fetch, scripts, pixels, resources, headers)
app/api/
  domains/route.ts   — staged scan API (266 lines)
  health/            — health check
  learning/route.ts  — learning system API
  recon/route.ts     — scan status API
components/
  SpfDashboard.tsx
  DomainIntelligence.tsx
docs/
  api-keys.md        — documents zero-cost approach
  detection-coverage.md — comprehensive coverage document (105 lines)
tests/
  recon.test.ts, spf.test.ts, intelligence.test.ts, export.test.ts, rendered-html.test.mjs
```

### Code standards (non-negotiable, already enforced)

- TypeScript strict mode. No `as any`, no `@ts-ignore`, no `@ts-expect-error`.
- No empty catch blocks. Catch blocks log a warning or return a typed fallback.
- Idempotent operations.
- Private-network blocking for all HTTP fetches (`lib/web/safe-fetch.ts`).
- Tests: `node --test` via `tsx`.
- 46 DNS questions per stage. 50 external subrequests per Worker invocation.

---

## What you are building (the actual gaps)

The platform already covers DNS, email, CT, DNS brute-force, ASN, TLS (cache), web-deep, paths, JS analysis, wayback, packages, WHOIS, CVE, learning, and all synthesis engines. The following modules are **not yet implemented** and are what you need to build.

### Module 1 — Spider.cloud integration

**Gap:** The current website scanner (`lib/web/scanner.ts`) fetches initial HTML only. It misses JavaScript-loaded technologies — advertising pixels loaded behind iframes, tag manager deployments, custom installations. Spider.cloud provides full-page JavaScript rendering via API.

**Build:**

1. **`lib/spider/client.ts`** — Typed TypeScript client for Spider.cloud. Authenticated via `SPIDER_API_KEY` env var. All methods have timeout, retry (max 2), graceful failure.

```typescript
export type SpiderRequestMode = "smart" | "http" | "chrome";
export type SpiderReturnFormat = "markdown" | "raw";

export type SpiderScrapeOptions = {
  url: string;
  request?: SpiderRequestMode;
  return_format?: SpiderReturnFormat;
  proxy_enabled?: boolean;
};

export type SpiderScrapeResult = {
  content: string; // rendered HTML (if chrome mode) or raw HTML/markdown
  url: string;
  status: number;
  error: string | null;
  costs: { total_cost: number };
};

export type SpiderCrawlPage = {
  url: string;
  status: number;
  content: string;
  content_type: string;
};

export class SpiderClient {
  scrape(options: SpiderScrapeOptions): Promise<SpiderScrapeResult>;
  crawl(options: SpiderCrawlOptions): AsyncGenerator<SpiderCrawlPage>;
  search(
    query: string,
    options?: { scrape_results?: boolean; num_results?: number; tbs?: string },
  ): Promise<SpiderSearchResult>;
  screenshot(
    url: string,
    options?: { request_mode?: SpiderRequestMode },
  ): Promise<{ screenshot: string }>;
  links(
    url: string,
    options?: { limit?: number; depth?: number },
  ): AsyncGenerator<string>;
  transform(html: string, options?: { readability?: boolean }): Promise<string>;
  unblocker(
    url: string,
    options?: SpiderScrapeOptions,
  ): Promise<SpiderScrapeResult>;
}
```

**Spider.cloud API endpoints (verified via Context7 docs):**

- `POST /scrape` — Returns `{ content, url, status, error, costs }`. With `request: "chrome"`, returns rendered HTML (DOM after JS execution). Does NOT return cookies, JS globals, or network logs — content only.
- `POST /crawl` — Follows links, fetches multiple pages. Supports streaming. Returns array of `{ url, status, content, content_type }`.
- `POST /search` — Web search with optional result scraping. Returns `{ results: [{ title, url, snippet }] }`.
- `POST /screenshot` — Full-page screenshot as base64 PNG.
- `POST /links` — URL discovery without full content extraction. Lower cost, faster.
- `POST /transform` — HTML to markdown conversion.
- `POST /unblocker` — Anti-bot bypass, CAPTCHA solving, fingerprint rotation.
- `browser.spider.cloud` — Cloud browser via WebSocket CDP: `wss://browser.spider.cloud/v1/browser?apiKey=...`. Connect Playwright for full programmatic control (cookies, JS globals, network requests, response headers).

2. **New stage `spider-render`** — Call Spider.cloud `POST /scrape` with `request: "chrome"`, `return_format: "raw"` to get rendered HTML. Run the existing fingerprint catalog (`detectionsFromRules`) against the rendered HTML. This catches technologies that inject `<script>` tags, `<meta>` tags, or DOM elements via JavaScript. Add to `RECON_STAGE_IDS`. Add `full-render` signal (already in the `signal` union).

3. **New stage `spider-capture`** (backend) — For deeper signal capture, use `browser.spider.cloud` via Playwright CDP. Connect to `wss://browser.spider.cloud/v1/browser?apiKey=...`, navigate to the URL, wait for network idle, then extract:
   - Cookies: `const cookies = await context.cookies()`
   - JavaScript globals: `await page.evaluate(() => Object.keys(window).filter(k => k.startsWith('__')))`
   - Network requests: `page.on('request', req => ...)` — captures all XHR/fetch URLs
   - Response headers: `page.on('response', res => res.headers())`
     Run the fingerprint catalog against all captured signals. This is the full BuiltWith "Full Index" approach. Add `network-capture` signal (already in the union). This runs on a backend service, not Workers.

4. **New stage `spider-screenshot`** — Call Spider.cloud `POST /screenshot` with `request_mode: "chrome"`. Store base64 PNG in the scan result. Add `screenshot` field to `WebsiteScanReport`.

5. **New stage `spider-search`** — Call Spider.cloud `POST /search` with the company name or domain. Find news, job postings (reveal tech stack), related domains. Use time filters (`tbs: "qdr:w"` for past week). Add `web-search` signal to the union.

6. **Extend `web-deep` stage** — Use Spider.cloud `POST /links` for fast URL discovery (supplements robots.txt/sitemap parsing). Use `POST /unblocker` for WAF-protected sites that block the normal scanner.

### Module 2 — Passive DNS database (S1)

**Gap:** Every DNS query from every scan is executed but not persisted historically. There's no way to query "what IPs did this hostname resolve to over time?"

**Build:**

- A logging layer around `DnsClient` (`lib/recon/dns.ts`) that writes every query + response + timestamp to a new `passive_dns` table.
- Every DNS query from every customer scan enriches the database.
- Query API: `lookupPassiveDns(hostname)` → historical resolutions with timestamps.
- Query API: `subdomainsForDomain(domain)` → all subdomains ever observed.
- The database starts empty and grows with every scan.
- Add a new stage `passive-dns` that queries the `passive_dns` table for the target domain's historical resolutions and produces `indicative` findings for historically-present but currently-absent infrastructure.
- Add `passive-dns` to `RECON_STAGE_IDS`. The `passive-dns` signal is already in the union.

**Database:** Add `passive_dns` table to `db/schema.ts`: (`id`, `hostname`, `record_type`, `value`, `ttl`, `first_seen`, `last_seen`, `source`). Index on `hostname`, `value`.

### Module 3 — Internet scanner service (S2, backend)

**Gap:** No port scanning or service detection. The platform detects web technologies but not exposed databases, admin panels, or open ports.

**Build:**

- A backend service (Node.js/Go/Rust) on a VPS or container.
- **masscan** (open source, free) for fast port scanning.
- **nmap** (open source, free) for service detection + banner grabbing.
- Internal API: `POST /scan { ip, ports }` → `{ open_ports: [{ port, service, banner, version }] }`.
- Results cached in `port_scan_results` table with 7-day TTL.
- **Scope:** only scan IPs discovered from the target domain's DNS. Never scan arbitrary IPs.
- Rate limiting: max 1 concurrent per IP, max 10 globally.
- **Note:** Choose a VPS provider that permits port scanning in their ToS (e.g., Hetzner; many mainstream providers like DigitalOcean prohibit it).
- Add a new stage `port-scan` to `RECON_STAGE_IDS`. Workers call the backend via `fetch`.
- The `port-scan` signal needs to be added to the union (it's not there yet).
- Severity: exposed DB without auth = Critical, exposed admin panel = Critical, exposed RDP/VNC = High, exposed SSH = Low.

**Database:** Add `port_scan_results` table to `db/schema.ts`: (`id`, `ip`, `port`, `service`, `version`, `banner`, `scanned_at`, `ttl_expires`). Index on `ip`, `(ip, port)`.

### Module 4 — TLS deep inspection (S3, backend)

**Gap:** Current TLS stage uses SSL Labs cache-only. No full certificate inspection, cipher analysis, or TLS version testing.

**Build:**

- Backend service performing TLS handshake to `https://<host>:<port>/`.
- Extracts: full certificate (PEM) → issuer, subject, SANs, validity, key type/strength, signature algorithm, chain. TLS version, cipher suite, ALPN, OCSP stapling, CT SCTs.
- Uses Node.js `tls`, Go `crypto/tls`, or Rust `rustls`.
- Internal API: `POST /tls-check { host, port }` → `{ certificate, tls_version, cipher_suite, ... }`.
- Results cached in `tls_scan_results` table with TTL.
- Extend the existing `tls` stage to call the backend service for full inspection when available, falling back to SSL Labs cache when the backend is unavailable.
- The `tls` and `tls-config` signals are already in the union.

**Database:** Add `tls_scan_results` table to `db/schema.ts`: (`id`, `host`, `port`, `certificate_pem`, `issuer`, `subject`, `sans_json`, `valid_from`, `valid_to`, `key_type`, `key_bits`, `signature_algorithm`, `tls_version`, `cipher_suite`, `ocsp_stapling`, `scanned_at`). Index on `host`.

### Module 5 — GitHub code repository exposure (F1)

**Gap:** No code repository scanning for leaked secrets or internal endpoint disclosure.

**Build:**

- New stage `github` — Search GitHub REST API (`https://api.github.com/search/code?q=...`) with a free personal access token (5,000 req/hr).
- Find orgs matching the domain. Enumerate public repos.
- Search code for: domain itself (internal URLs), secret patterns (AWS `AKIA...`, GCP JSON, Azure keys, Slack tokens, Stripe keys, private keys, DB connection strings), IaC files, Dockerfiles, CI/CD config, `package.json`/`requirements.txt`/`go.mod`, `.env.example`.
- Do NOT clone repos. Search API only.
- Add `github` to `RECON_STAGE_IDS`. Add `code` signal to the union (not there yet — `package-registry` is there but not `code`).
- Requires `GITHUB_TOKEN` env var (free).

### Module 6 — Reverse WHOIS index (H2)

**Gap:** WHOIS data is collected (`domainWhois` table) but there's no reverse index to find "all domains sharing this registrant email."

**Build:**

- Add a `reverse_whois` table to `db/schema.ts`: (`registrant_email`, `domain`, `first_seen`). Index on `registrant_email`.
- When WHOIS data is collected (existing `whois` stage), also insert into `reverse_whois`.
- Add a query API: `domainsForRegistrant(email)` → all domains sharing that email.
- The database starts empty and grows with every scan.
- Add `reverse-whois` signal to the union (not there yet).
- During the `whois` stage, query the reverse index and produce `indicative` findings for related domains.

### Module 7 — Analytics ID correlation index (H3)

**Gap:** Analytics IDs are extracted during JS analysis and web-deep stages but not persisted to a cross-domain index.

**Build:**

- Add an `analytics_ids` table to `db/schema.ts`: (`id`, `analytics_id`, `type`, `domain`, `first_seen`, `last_seen`). Index on `analytics_id`, `(analytics_id, domain)`.
- When analytics IDs are extracted (existing `js-analysis` and `web-deep` stages), also insert into `analytics_ids`.
- Add a query API: `domainsForAnalyticsId(id)` → all domains sharing that analytics ID.
- The database starts empty and grows with every scan.
- Add `analytics-id` signal to the union (not there yet).
- Produce `indicative` findings for related domains (sister sites, acquired brands).

### Module 8 — Cross-domain correlation (I4)

**Gap:** No correlation of findings across related domains discovered via reverse WHOIS or analytics IDs.

**Build:**

- Add a `corporate_domains` table to `db/schema.ts`: (`domain_id`, `related_domain`, `relationship`, `source`). Index on `domain_id`.
- Add a `domain_correlations` table: (`domain_id`, `related_domain_id`, `correlation_type`, `shared_value`). Index on `domain_id`.
- When related domains are discovered (from reverse WHOIS or analytics IDs), add to `corporate_domains`.
- Correlate: shared infrastructure (same IPs, NS, MX), shared tech stack, shared analytics IDs.
- Build a corporate infrastructure graph.
- Add `CorporateGraph` section to `ReconResult`.
- This runs during `assembleReconResult` as a synthesis step.

### Module 9 — Technology fingerprint database (S8)

**Gap:** Technology detections are stored per-domain in `domainTools` but there's no global reverse index ("all domains using Shopify").

**Build:**

- Add a `tech_detections` table to `db/schema.ts`: (`id`, `technology_id`, `technology_name`, `domain`, `evidence_json`, `first_seen`, `last_seen`, `active`, `source`). Index on `technology_id`, `domain`.
- Every `DetectedTechnology` from every scan is logged to `tech_detections`.
- Query API: `domainsUsingTechnology(technologyId)` → reverse index.
- Query API: `technologyHistory(domain)` → adoption/removal timeline.
- The database starts empty and grows with every scan.
- This is the BuiltWith replacement — "show me all domains using Shopify."

### Module 10 — Subdomain global index (S7)

**Gap:** CT subdomains are stored per-domain in `ctSubdomains` but there's no global index across all domains and all sources.

**Build:**

- Add a `subdomain_index` table to `db/schema.ts`: (`id`, `subdomain`, `root_domain`, `source`, `first_seen`, `last_seen`). Index on `root_domain`, `subdomain`.
- Every subdomain from any source (CT, CNAME probes, brute-forcing, passive DNS, website scanning) is logged to `subdomain_index`.
- Query API: `subdomainsForDomain(domain)` → all subdomains ever observed across all sources and all scans.
- The database starts empty and grows with every scan.

### Module 11 — NVD CVE database self-hosted (S6)

**Gap:** Current CVE stage queries the NVD API directly (2 version queries per scan, rate-limited). A self-hosted database would enable unlimited lookups.

**Build:**

- Download NVD CVE JSON feeds (`https://nvd.nist.gov/vuln/data-feeds`) — free, public, updated hourly.
- A sync service (backend) downloads and parses into a `cve_database` table. Full database ~200MB.
- Sync runs daily.
- Query API: `lookupCves(cpeString)` → matching CVEs. Fast, no rate limits.
- `version_to_cpe` mapping table for version→CPE→CVE lookup.
- Extend the existing `cve` stage to query the self-hosted database instead of the NVD API.

**Database:** Add `cve_database` table to `db/schema.ts`: (`cve_id`, `cpe_string`, `cvss_score`, `cvss_severity`, `description`, `published_at`, `modified_at`, `synced_at`). Index on `cpe_string`. Plus `version_to_cpe` table.

### Module 12 — Original fingerprint pattern expansion

**Gap:** The catalog has 250+ rules but needs expansion to match BuiltWith's coverage. Do NOT import GPL-licensed databases (Enthec WebAppalyzer is GPL v3). Write original patterns.

**Build:**

- Extend `lib/recon/catalog.ts` with original fingerprint patterns for additional technologies. Fingerprint patterns (facts about how technologies expose themselves) are not copyrightable; specific JSON databases are.
- For each technology, write 2-5 patterns across different signal types based on publicly documented signals.
- Technologies to add patterns for (by category):

  **Web frameworks & CMS:** WordPress, Drupal, Joomla, Ghost, Shopify, Squarespace, Wix, Webflow, Framer, Next.js, Nuxt.js, Gatsby, Hugo, Jekyll, Django, Laravel, Rails, Express, Spring Boot, ASP.NET, Flask, FastAPI.

  **Analytics & tracking:** Google Analytics (UA- and G- prefixes), Google Tag Manager (GTM-), Facebook Pixel (fbq), LinkedIn Insight Tag, Twitter Pixel, TikTok Pixel, Microsoft Clarity, Hotjar, FullStory, LogRocket, Mixpanel, Amplitude, PostHog, Plausible, Fathom, Matomo.

  **CDN & hosting:** Cloudflare, AWS CloudFront, Fastly, Akamai, Azure CDN, Google Cloud CDN, Vercel, Netlify, Heroku, GitHub Pages, GitLab Pages, Render, Fly.io, Railway.

  **Authentication:** Auth0, Okta, OneLogin, Clerk, WorkOS, Stytch, Azure AD, Google Workspace.

  **Ecommerce & payments:** Shopify, Stripe (stripe.js), Braintree, Recurly, Chargebee, PayPal, Square, WooCommerce, BigCommerce, Magento.

  **Marketing & CRM:** HubSpot, Marketo, Pardot, Klaviyo, Mailchimp, Brevo, Segment, Braze, Iterable, Customer.io, Salesforce.

  **Support & chat:** Zendesk, Intercom, Freshdesk, Help Scout, Crisp, Tawk.to, Drift, Olark.

  **Recruiting:** Greenhouse, Lever, Workable, Ashby, BambooHR.

  **Monitoring:** Sentry, Bugsnag, Datadog, New Relic, LogRocket, Statuspage, UptimeRobot.

  **Documentation:** GitBook, ReadMe, Docusaurus, Mintlify.

  **WAF & security:** Cloudflare WAF, AWS WAF, Akamai, Imperva, Sucuri, F5, ModSecurity.

  **Databases (exposed):** Elasticsearch, MongoDB, Redis, CouchDB, Memcached, Cassandra.

  **Admin panels (exposed):** Jenkins, Grafana, Kibana, Tomcat Manager, Rancher, Portainer.

  **Cloud providers (from DNS/IP):** AWS, GCP, Azure (from CNAME patterns and IP CIDR ranges).

### Module 13 — Background crawling pipeline

**Gap:** The tech fingerprint database (S8) only grows from customer scans. A background pipeline continuously crawls top domains to build coverage.

**Build:**

1. Download the Tranco top 10K domains from `https://tranco-list.eu/` (free, no account).
2. For each domain, call Spider.cloud `POST /crawl` with `request: "chrome"`, `limit: 5`, `depth: 2`.
3. Run the fingerprint catalog against each crawled page's rendered HTML.
4. Insert detected technologies into `tech_detections` (S8) with `source: "background-crawl"`.
5. Schedule: run continuously, cycling through the Tranco list. At 100 domains/day with 5 pages each, that's 500 pages/day. In 100 days, you've covered the top 10K domains.
6. Create `backend/background-crawl/` for this pipeline.

### Module 14 — AXFR zone transfer (backend)

**Gap:** AXFR requires raw TCP DNS, which Workers cannot do. Documented as a known limit in `docs/detection-coverage.md`.

**Build:**

- Backend service attempts AXFR against each authoritative NS from the `foundation` stage.
- If AXFR succeeds, parse the zone file, extract all records. Critical-severity finding.
- Add `axfr` signal (already in the union).
- Workers call the backend via `fetch` during a new `axfr` stage.

### Module 15 — Marketing tag & pixel detection (Tag Explorer-style)

**Gap:** The platform detects technologies from HTML, headers, cookies, and JS globals, but never from **network request traffic**. Tag Explorer (InfoTrust/Tag Inspector) works fundamentally differently: it records every network request the browser makes when loading a page, classifies each request against a 2,200+ platform library, catches piggybacking tags (tags loaded through other tags), decodes data payloads (what user data each tag sends), and detects data layers (GTM `dataLayer`, Tealium `utag_data`, Adobe `digitalData`, Segment `analytics`). This is a richer signal than DOM fingerprinting because it catches tags that never touch the DOM — beacon API sends, image pixels, XHR data transmissions, server-side redirects to tracking domains.

**Build:**

1. **Marketing tag catalog** — `lib/recon/tag-catalog.ts`. Original classification rules mapping network request URL patterns to known marketing/advertising/analytics platforms. Each rule has: `id`, `platformName`, `category` (Analytics, Advertising, CRM & marketing, Tag manager, Customer data platform, A/B testing, Session replay), `urlPattern` (regex or hostname match), `requestMethods` (GET/POST), `dataParams` (known query/body parameter names the platform sends). Write original patterns — do NOT import any third-party tag library. Target 300+ platform rules across categories:

   **Tag managers:** Google Tag Manager (googletagmanager.com/gtm.js), Tealium (tags.tiqcdn.com), Adobe Experience Platform Launch (assets.adobedtm.com), Segment (cdn.segment.com/analytics.js), Ensighten.

   **Analytics:** Google Analytics UA (google-analytics.com/analytics.js, collect), GA4 (googletagmanager.com/gtag/js, google-analytics.com/g/collect), Adobe Analytics (omtrdc.net, 2o7.net), Mixpanel (mixpanel.com/track), Amplitude (api.amplitude.com), PostHog (app.posthog.com/capture), Plausible (plausible.io/api/event), Fathom, Matomo (matomo.js, piwik.js), Heap (heapanalytics.com), ClickTale.

   **Advertising pixels:** Facebook/Meta Pixel (connect.facebook.net/en_US/fbevents.js, facebook.com/tr), Google Ads (googleads.g.doubleclick.net/pagead/conversion, google.com/pagead/), TikTok Pixel (analytics.tiktok.com/i18n/pixel.js), LinkedIn Insight Tag (snap.licdn.com/li.lms-analytics/insight.min.js), Twitter/X Pixel (analytics.twitter.com/i/adsct), Pinterest Tag (ct.pinterest.com/v3), Snapchat Pixel (sc-static.net/scevent.min.js), Reddit Pixel (reddit.com/static/ads/pixel.js), Bing Ads (bat.bing.com/bat.js), Criteo, Taboola, Outbrain, The Trade Desk, Amazon Ads.

   **CRM & marketing automation:** HubSpot (js.hs-scripts.com, js.hs-analytics.net), Marketo (munchkin.marketo.net), Pardot (pi.pardot.com), Klaviyo (static.klaviyo.com/onsite), Mailchimp (chimpstatic.com), Brevo (sibautomation.com), Salesforce (salesforceliveagent.com), Iterable, Braze (js.appboycdn.com), Customer.io, mParticle.

   **Session replay & A/B testing:** Hotjar (static.hotjar.com), FullStory (fullstory.com/s/fs.js), LogRocket (cdn.lr-ingest.io), Microsoft Clarity (clarity.ms), Optimizely (cdn.optimizely.com), VWO (dev.visualwebsiteoptimizer.com), LaunchDarkly.

   **Customer data platforms:** Segment (already in tag managers), mParticle, Tealium AudienceStream, Lytics.

   **B2B identity & visitor de-anonymization:** See Module 16 — this is a dedicated, comprehensive capability with 40+ tools and multi-vector detection. The B2B identity rules live in `lib/recon/identity-catalog.ts` (separate from the general marketing tag catalog).

2. **Network request classifier** — `lib/recon/tag-classifier.ts`. Takes the raw network requests captured by `spider-capture` (Module 1, stage 3) and classifies each against the tag catalog. For each matching request, extract:
   - Platform name and category (from catalog rule)
   - Request URL, method, and content type
   - Data parameters sent: parse query string and POST body for known parameter names (e.g., Facebook `fbq` sends `event_name`, `event_id`, `user_data` with email hashes; GA4 sends `en` for event name, `cid` for client ID, `uid` for user ID)
   - Piggyback chain: if request A loaded script B which made request C, record the chain (requires `initiator` field from CDP network events)
   - Data layer source: which tag manager or data layer triggered this tag

3. **Data layer detection** — During `spider-capture`, also extract data layer state from the page via `page.evaluate()`:
   - GTM `dataLayer` array (all pushes, cumulative state)
   - Tealium `utag_data` object
   - Adobe `digitalData` object (W3C spec)
   - Segment `analytics` write key and queued events
   - Custom `window.dataLayer` or `window.__dataLayer`
   - Record: data layer type, version, key fields present, e-commerce events detected

4. **New stage `tag-detection`** (backend, depends on `spider-capture`) — Runs after `spider-capture` has captured network requests. Classifies all captured requests against the tag catalog. Produces `MarketingTagFinding[]` and `DataLayerFinding[]`. Add `tag-detection` to `RECON_STAGE_IDS`. Add `marketing-tag` signal to the union.

5. **New types:**

```typescript
export type MarketingTagFinding = {
  platformName: string;
  category: TechnologyCategory;
  requestUrl: string;
  requestMethod: string;
  contentType: string | null;
  dataParams: { name: string; value: string }[];
  piggybackChain: string[]; // ["gtm.js", "analytics.js", "collect"]
  dataLayerSource: string | null; // "GTM", "Tealium", "Adobe", "Segment", null
  evidence: TechnologyEvidence;
};

export type DataLayerFinding = {
  type: "adobe" | "gtm" | "segment" | "tealium" | "custom";
  version: string | null;
  keyFields: string[];
  ecommerceEventsDetected: boolean;
  writeKey: string | null;
};
```

6. **Extend `PublicIntelligence`** — Add `marketingTags?: MarketingTagFinding[]` and `dataLayer?: DataLayerFinding[]`.

7. **Extend `WebsiteScanReport`** — Add `tagCount: number | null` and `piggybackedTagCount: number | null`.

8. **Synthesis** — In `synthesis.ts`, add a marketing infrastructure assessment: tag manager present, tag count (governance signal), piggybacking detected (unauthorized tags), data layer health, consent management detected. Feed into `BusinessProfile.techSophistication` (heavy tag usage = marketing-mature organization). Feed into `SecurityPosture.webSecurity` (excessive piggybacking = governance gap). **B2B identity tools** (RB2B, 6sense, Demandbase, Clearbit, Leadfeeder) detected = company actively de-anonymizes visitors → feed into `BusinessProfile.companyStage` (sales-mature/growth-stage) and flag as a privacy risk in `SecurityPosture.webSecurity` (visitor de-anonymization without explicit consent is a GDPR/CCPA risk).

9. **Privacy/GDPR signal** — Detect consent management platforms (OneTrust, Cookiebot, TrustArc, Quantcast Choice) from network requests and DOM. Flag tags firing before consent. This is a compliance signal, not just technology detection.

**Database:** No new table needed — marketing tag findings are stored as `DetectedTechnology` entries with `signal: "marketing-tag"` evidence. The tag catalog rules live in `lib/recon/tag-catalog.ts` (code, not data).

### Module 16 — B2B identity & visitor de-anonymization detection (comprehensive)

**Gap:** Module 15 covers general marketing tags. B2B visitor de-anonymization is a distinct, high-value category that deserves dedicated treatment. These tools cross-reference browser fingerprints, IP addresses, device IDs, and third-party cookies against identity graphs to identify website visitors at the person or company level — without them filling out a form. Detecting them reveals: (1) the company's sales intelligence stack, (2) whether they actively de-anonymize visitors (GDPR/CCPA privacy risk), (3) their sales maturity and go-to-market sophistication, (4) potential data sharing with third-party identity graphs.

**This is the primary focus of the expansion.** The detector must be exhaustive — 40+ tools across 7 sub-categories — and use multi-vector detection (script src, JS globals, cookies, network requests, DOM elements, CSP headers).

**Build:**

1. **Identity tool catalog** — `lib/recon/identity-catalog.ts`. Original classification rules for 40+ B2B identity tools, organized by sub-category. Each rule has: `id`, `platformName`, `subCategory` (person-level, company-level, ABM, call-tracking, buyer-intent, sales-intel, regional), `identificationLevel` ("person" | "company" | "both"), `detectionPatterns` (script src regex, JS global name, cookie name pattern, network endpoint hostname), `privacyRisk` ("high" | "medium" | "low"), `description`. All patterns verified against real GitHub repos and official docs. Write original patterns — do NOT import any third-party database.

   **Sub-category 1: Person-level visitor identification** (identifies individual people by name/email/LinkedIn)

   | Tool                 | Script src pattern                                                | JS global                                                                  | Network endpoint                                               |
   | -------------------- | ----------------------------------------------------------------- | -------------------------------------------------------------------------- | -------------------------------------------------------------- |
   | RB2B                 | `b2bjsstore.s3.us-west-2.amazonaws.com/b/{KEY}/{FILE}.js.gz`      | `window.reb2b` (methods: `identify`, `collect`)                            | `b2bjsstore.s3.us-west-2.amazonaws.com`                        |
   | Retention.com (Grow) | Dynamic injection via `geq` global                                | `window.geq` (methods: `page()`, `trackOrder()`, `event()`, `addToCart()`) | `app.retention.com`                                            |
   | Leadpipe             | `cdn.leadpipe.com/v1/lp.js`                                       | `data-site` attribute                                                      | `cdn.leadpipe.com`                                             |
   | Warmly               | `opps-widget.getwarmly.com/warmly.js?clientId=XXX`                | script id `warmly-script-loader`                                           | `opps-api.getwarmly.com/api/sessions/trpc`                     |
   | Koala                | `cdn.getkoala.com/v1/{pubkey}/sdk.js`                             | `window.ko` (methods: `identify`, `track`, `qualify`, `ready`)             | `cdn.getkoala.com`                                             |
   | Vector               | `*.vector.co` (CSP connect-src)                                   | `window.vector` (method: `identify`)                                       | `pixel.vector.co`                                              |
   | Apollo.io            | `assets.apollo.io/micro/website-tracker/tracker.iife.js?nocache=` | `window.trackingFunctions`, `window.initApollo`                            | `assets.apollo.io` (endpoint: `track_request`, 204 on success) |

   **Sub-category 2: Company-level visitor identification** (IP reverse lookup to company)

   | Tool                   | Script src pattern                                                                                                                                       | JS global                            | Network endpoint                                     |
   | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | ---------------------------------------------------- |
   | Leadfeeder / Dealfront | `sc.lfeeder.com/lftracker_v1_{SS}_{EX}.js`                                                                                                               | `window.ldfdr`                       | `sc.lfeeder.com`                                     |
   | Clearbit Reveal        | `tag.clearbitscripts.com/v1/pk_{KEY}/tags.js` OR `reveal.clearbit.com/v1/clearbit.min.js` OR `reveal.clearbit.com/v1/companies/reveal?authorization=pk_` | `window.clearbit`, `window.reveal`   | `reveal.clearbit.com`, `tag.clearbitscripts.com`     |
   | Albacross              | `serve.albacross.com/track.js`                                                                                                                           | `window._nQc` (numeric ID)           | `serve.albacross.com`                                |
   | Visitor Queue          | `t.visitorqueue.com/p/tracking.min.js?id={ID}`                                                                                                           | `vqTrackId()`                        | `visitorqueue.com/api/v1`                            |
   | Snitcher               | `cdn.snitcher.com/releases/latest/radar.min.js`                                                                                                          | `window.Snitcher` (namespace config) | `radar.snitcher.com`, `cdn.snitcher.com`             |
   | KickFire               | `twin-iq.kickfire.com/twin.js?{ID}`                                                                                                                      | —                                    | `api.kickfire.com`                                   |
   | Pocus                  | `pocustrack.com/pocus.js`                                                                                                                                | —                                    | `api-ingest.pocustrack.com/pocus-track/{project-id}` |
   | Common Room            | Dynamic per-workspace snippet                                                                                                                            | —                                    | `commonroom.io`                                      |
   | SalesIntel             | Dynamic, filter `scriptintel` in URL                                                                                                                     | —                                    | `salesintel.io`                                      |

   **Sub-category 3: ABM + intent platforms** (account-based marketing with visitor tracking)

   | Tool               | Script src pattern                                                           | JS global                                                                | Network endpoint                           |
   | ------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------ | ------------------------------------------ |
   | 6sense             | `j.6sc.co/6si.min.js` OR `j.6sc.co/j/{UUID}.js`                              | `window._6si` (push: `setToken`, `setEndpoint`, `enableEventTracking`)   | `b.6sc.co` (endpoint), `j.6sc.co` (script) |
   | Demandbase         | `tag.demandbase.com/{HASH}.min.js` OR `tag.demandbase.com/partnertag.min.js` | script id `demandbase_js_lib`, `window.DemandbasePartnerTag`             | `tag.demandbase.com`, `api.demandbase.com` |
   | Terminus           | Dynamic per-account script                                                   | —                                                                        | `terminus.services`                        |
   | RollWorks (AdRoll) | `s.adroll.com/j/roundtrip.js`                                                | `window.adroll_adv_id`, `window.adroll_pix_id`, `window.__adroll_loaded` | `s.adroll.com`, `a.adroll.com`             |
   | Mutiny             | `client-registry.mutinycdn.com/personalize/client/{id}.js`                   | —                                                                        | `client-registry.mutinycdn.com`            |
   | CaliberMind        | `cdn.calibermind.com/{key}.js`                                               | `window.analytics`                                                       | `cdn.calibermind.com`                      |

   **Sub-category 4: Call tracking & attribution** (DNI — dynamic number insertion)

   | Tool                | Script src pattern                                        | JS global                                  | Network endpoint                                                       |
   | ------------------- | --------------------------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------- |
   | CallRail            | `cdn.callrail.com/companies/{XXXXX}/{YYYYY}/swap.js`      | `window.CallRail` (callback: `onComplete`) | `cdn.callrail.com`, `api.callrail.com`                                 |
   | Invoca              | `solutions.invocacdn.com/js/networks/{N}/{T}/tag-live.js` | —                                          | `api.invoca.net/pixels/conversion/{ID}.gif`, `solutions.invocacdn.com` |
   | Marchex             | `web-2-tel.com/sdk?identifier={uuid}`                     | —                                          | `web-2-tel.com`, `edgeapi.marchex.io`                                  |
   | DialogTech          | Dynamic script                                            | `window._st`                               | —                                                                      |
   | CallTrackingMetrics | `{subdomain}.tctm.co/t.js`                                | —                                          | `*.tctm.co`, `cdn.tctm.co`                                             |
   | WhatConverts        | WhatConverts tracking script                              | —                                          | `api.whatconverts.com`                                                 |

   **Sub-category 5: Buyer intent data**

   | Tool            | Script src pattern                                              | JS global                 | Network endpoint               |
   | --------------- | --------------------------------------------------------------- | ------------------------- | ------------------------------ |
   | Bombora         | Dynamic per-account JS tag                                      | `_ml` object (`_ml.us.*`) | `bombora.com` (per-account)    |
   | G2 Buyer Intent | `tracking.g2crowd.com/attribution_tracking/conversions/{id}.js` | —                         | `tracking.g2crowd.com`         |
   | Clickagy        | `tags.clickagy.com/data.js`                                     | —                         | `aorta.clickagy.com/pixel.gif` |
   | TrustRadius     | Mostly server-side                                              | —                         | —                              |

   **Sub-category 6: Sales intelligence with visitor tracking**

   | Tool               | Script src pattern                                                        | JS global         | Network endpoint                                            |
   | ------------------ | ------------------------------------------------------------------------- | ----------------- | ----------------------------------------------------------- |
   | ZoomInfo WebSights | `ws-assets.zoominfo.com/formcomplete.js` OR `js.zi-scripts.com/zi-tag.js` | `_zitok`, `_vtok` | `wss.zoominfo.com/pixel/{token}`, `js.zoominfo-scripts.com` |
   | Lusha              | Dynamic per-account pixel                                                 | —                 | `lusha.com` (API: `POST /v3/companies/website-visits`)      |
   | Clay               | `app.clay.com/tracker.js`                                                 | —                 | `app.clay.com`                                              |

   **Sub-category 7: Regional / niche**

   | Tool                   | Script src pattern | JS global      | Network endpoint                     |
   | ---------------------- | ------------------ | -------------- | ------------------------------------ |
   | Vainu (Nordics)        | —                  | —              | `api.vainu.io/api/v3/organizations/` |
   | Dealfront/Wingman (EU) | Same as Leadfeeder | `window.ldfdr` | —                                    |

2. **Multi-vector detection engine** — `lib/recon/identity-detector.ts`. Detects identity tools across FIVE signal vectors, not just script src:

   a. **Script src matching** — regex match against `<script src>` URLs in captured HTML and network requests. Handles protocol-relative (`//`) and https variants.
   b. **JS global detection** — `page.evaluate()` to check for known global variables (`window.reb2b`, `window._6si`, `window.ldfdr`, `window.geq`, `window.ko`, `window.Snitcher`, `window._nQc`, `window.adroll_adv_id`, `window._st`, `window.trackingFunctions`, `window.DemandbasePartnerTag`, `window.clearbit`, `window.analytics`). Check both existence and type (function vs object vs array).
   c. **Cookie name matching** — check `document.cookie` and CDP `context.cookies()` for known cookie patterns (e.g., `_zitok` for ZoomInfo, `warmly_{hash}` for Warmly, `reb2b` cookies, Demandbase cookies).
   d. **Network request hostname matching** — classify all captured network requests against known endpoint hostnames (`b.6sc.co`, `tag.demandbase.com`, `reveal.clearbit.com`, `sc.lfeeder.com`, `serve.albacross.com`, `api.invoca.net`, `cdn.callrail.com`, `web-2-tel.com`, `*.tctm.co`, `tracking.g2crowd.com`, `aorta.clickagy.com`, `ws-assets.zoominfo.com`, `assets.apollo.io`, `app.clay.com`).
   e. **CSP header analysis** — parse Content-Security-Policy `script-src` and `connect-src` directives for known identity tool domains (e.g., `*.vector.co` in CSP reveals Vector even if the script is dynamically injected).

3. **Identity finding type** — Richer than a generic `MarketingTagFinding`:

```typescript
export type IdentityToolFinding = {
  platformName: string;
  subCategory:
    | "ABM"
    | "buyer-intent"
    | "call-tracking"
    | "company-level"
    | "person-level"
    | "regional"
    | "sales-intel";
  identificationLevel: "company" | "person" | "both";
  privacyRisk: "high" | "medium" | "low";
  detectionVectors: (
    "cookie" | "csp" | "js-global" | "network" | "script-src"
  )[];
  scriptSrc: string | null;
  jsGlobal: string | null;
  cookieNames: string[];
  networkEndpoints: string[];
  evidence: TechnologyEvidence;
};

export type IdentityProfile = {
  tools: IdentityToolFinding[];
  personLevelTools: IdentityToolFinding[];
  companyLevelTools: IdentityToolFinding[];
  callTrackingTools: IdentityToolFinding[];
  intentTools: IdentityToolFinding[];
  abmTools: IdentityToolFinding[];
  totalToolsDetected: number;
  deAnonymizesVisitors: boolean;
  deAnonymizesAtPersonLevel: boolean;
  consentManagementDetected: boolean | null;
  privacyRiskScore: number; // 0-100, higher = more risk
  salesMaturityScore: number; // 0-100, higher = more mature GTM
};
```

4. **New stage `identity-detection`** (backend, depends on `spider-capture`) — Runs after `spider-capture`. Runs all five detection vectors against captured data. Produces `IdentityProfile`. Add `identity-detection` to `RECON_STAGE_IDS`. Add `identity-tool` signal to the union.

5. **Extend `PublicIntelligence`** — Add `identityProfile?: IdentityProfile`.

6. **Extend `WebsiteScanReport`** — Add `identityToolCount: number | null` and `deAnonymizesVisitors: boolean | null`.

7. **Synthesis** — In `synthesis.ts`, add an identity infrastructure assessment:
   - Feed `BusinessProfile.companyStage`: person-level tools (RB2B, Vector, Apollo) = growth-stage sales-mature org; ABM tools (6sense, Demandbase) = enterprise; call tracking = services/healthcare vertical.
   - Feed `BusinessProfile.techSophistication`: multiple identity tools = high sophistication.
   - Feed `BusinessProfile.keyVendors`: list detected identity platforms as key vendors.
   - Feed `SecurityPosture.webSecurity`: person-level de-anonymization without consent management = privacy risk finding (medium severity). Multiple call tracking tools = governance gap.
   - Feed `MaturityAssessment.securityMaturity`: consent management present + identity tools = mature; identity tools without consent = developing.
   - New `IdentityRiskAssessment` in synthesis: privacy risk score (0-100), sales maturity score (0-100), de-anonymization capability summary, consent gap analysis.

8. **Consent management cross-check** — If identity tools are detected but no consent management platform (OneTrust, Cookiebot, TrustArc, Quantcast Choice, Didomi, Sourcepoint) is detected, flag as a **privacy risk finding** (medium severity, GDPR/CCPA). If consent management IS detected, check whether identity tool scripts load before or after consent (via network request timing). Tags firing before consent = high severity.

9. **Piggyback detection** — Identity tools often load through tag managers. Record the piggyback chain: which tag manager loaded which identity tool. This reveals unauthorized identity tools that the site owner may not know are running.

10. **Cross-domain correlation** — When an identity tool is detected (e.g., Clearbit Reveal with `pk_3b8bb5ef85b03b3e0d9bd2165914fee4`), extract the public API key and store in `analytics_ids` table (Module 7). Query for other domains sharing the same key → sister sites, acquired brands, same marketing team.

**Database:** No new table — identity findings stored as `DetectedTechnology` entries with `signal: "identity-tool"` and category `"B2B identity & visitor tracking"`. API keys extracted from identity tool scripts go into the existing `analytics_ids` table (Module 7).

---

## Integration requirements

For every new module:

1. **New stage(s)** — add to `RECON_STAGE_IDS` in `lib/recon/types.ts`. Wire into `runReconStage` (`lib/recon/stages.ts`) and/or `runPublicIntelligenceStage` (`lib/recon/intelligence.ts`). Update `ReconCoverage`.
2. **Evidence schema** — extend `TechnologyEvidence["signal"]` union as needed (add: `port-scan`, `code`, `reverse-whois`, `analytics-id`, `web-search`, `network-capture`, `marketing-tag`, `identity-tool`). The following signals are already in the union: `full-render` (not there — add it), `passive-dns` (not there — add it). Check the current union before adding.
3. **Catalog rules** — write original fingerprint patterns in `lib/recon/catalog.ts` using the existing `FingerprintRule` format and `r()` helper. Do NOT import any GPL-licensed fingerprint database. For Module 15, write marketing tag classification rules in `lib/recon/tag-catalog.ts` (network-request-based, separate from the HTML/header fingerprint catalog). For Module 16, write B2B identity tool classification rules in `lib/recon/identity-catalog.ts` (multi-vector: script-src, JS globals, cookies, network endpoints, CSP).
4. **Spider.cloud client** — create `lib/spider/client.ts` with the `SpiderClient` class. All Spider.cloud calls go through this client. Authenticated via `SPIDER_API_KEY` env var.
5. **Database** — add new tables to `db/schema.ts`: `passive_dns`, `port_scan_results`, `tls_scan_results`, `reverse_whois`, `analytics_ids`, `subdomain_index`, `tech_detections`, `cve_database`, `version_to_cpe`, `corporate_domains`, `domain_correlations`. Add Drizzle migrations under `drizzle/`.
6. **Backend service** — create `backend/` directory with: scanner service (Module 3), TLS service (Module 4), NVD sync service (Module 11), Spider.cloud CDP integration (Module 1, stage 3), background crawling pipeline (Module 13), AXFR service (Module 14). Document internal API contracts. Workers call via `fetch` with internal auth token.
7. **API** — the staged contract in `app/api/domains/route.ts` must accept the new stage names and return the correct `nextStage`. The frontend (`components/SpfDashboard.tsx`) must show progress for new stages.
8. **DNS client reuse** — use existing `DnsClient`. Respect 46-question-per-stage limit. Every query writes to `passive_dns` (Module 2).
9. **HTTP fetch safety** — same private-IP blocking, redirect limiting, size capping, HTTPS-only as `lib/web/safe-fetch.ts`.
10. **Rate limiting** — every external call (Spider.cloud, GitHub, crt.sh, RDAP, RIPE, Wayback, npm, PyPI, Docker Hub) has timeout, retry (max 2), graceful failure.
11. **Tests** — `node --test` via `tsx`. Positive detection, lookalike rejection, correct evidence shape. Add to `test:unit` script in `package.json`.
12. **Types** — `npm run types`. No errors. No `as any`.
13. **Documentation** — update `docs/detection-coverage.md` with new signals and sources. Update `docs/api-keys.md` to document `SPIDER_API_KEY` and `GITHUB_TOKEN`. Create `docs/spider-cloud-integration.md` and `docs/backend-service.md`.

## Constraints

- **No third-party paid data APIs.** No Shodan, SecurityTrails, HIBP, DomainTools, BuiltWith, Rapid7 FDNS, or BigQuery/HTTP Archive.
- **No GPL-licensed code or data.** Write original fingerprint patterns. Do not import Enthec WebAppalyzer or any GPL-licensed fingerprint database.
- **No cost risk** — except Spider.cloud (approved). All other data sources are free with no cost risk.
- **Read-only and non-destructive.** GET/HEAD only to target infrastructure. No auth attempts. No payload submission. No actual path traversal — only pattern observation for WAF detection.
- **Cloudflare Workers compatible (edge modules).** No Node.js built-ins. Use `fetch`. Respect 50-subrequest limit.
- **Backend service for heavy modules.** Port scanning, TLS inspection, AXFR, Spider.cloud CDP integration, NVD sync, and background crawling run on a self-hosted backend service. Choose a VPS provider that permits port scanning.
- **Spider.cloud for web rendering (approved 2026-07-28, bounded scope).** The implemented Worker-safe fallback uses one `/v1/unblocker` request only after direct retrieval is classified as blocked, with Chrome rendering, a 24-hour cache, no retry, and a 100-credit run/page ceiling. Current Spider API documentation exposes `event_tracker` request/response output for browser rendering; SenderStack accepts that output defensively and stores only normalized URL/method/status/field-name evidence. Raw traffic, cookies, token/header values, and literal payload values are discarded. Full crawling, search, screenshots, automation, and CDP sessions remain out of scope.
- **Deep URL inventory (expanded 2026-08-02, free and user-triggered).** URL inventory is a separate resumable public read-only workflow, not part of the standard scan and not a Spider.cloud crawl. It follows published robots rules but continues through other public sources when robots.txt is absent; checks bounded standard sitemap/feed/manifest/service-worker locations; recursively parses sitemap indexes; discovers same-site links, pagination, form actions, canonical/alternate URLs, JSON-LD, meta refreshes, redirects, JavaScript imports and static routes, public source maps, framework/web-app manifests, prior SenderStack paths, Wayback evidence when the normal scan has none, and one bounded latest-index Common Crawl query. It separates pages, API-endpoint evidence, and dynamic route patterns; page candidates are directly verified only when the page budget permits, while API/route templates are never invoked. Records preserve all discovery sources, crawl depth, SenderStack first-seen/last-seen/last-checked dates, and separate public-archive capture dates. Defaults are 500 verified pages and depth 6, with hard limits of 1,000 pages, depth 12, 50 sitemap documents, and 5,000 inventory/frontier candidates. Archive failures degrade gracefully. Completion means the bounded public frontier was exhausted, not that every private or unlinked path is known. The crawler never authenticates, submits forms, executes page JavaScript, sends API payloads, or stores sensitive query values or external redirect query values.
- **No type suppression.** No `as any`, `@ts-ignore`, `@ts-expect-error`.
- **Idempotent.** Re-running a stage must not duplicate data.
- **Evidence-backed.** Every claim includes the exact query/URL that produced it.
- **Graceful degradation.** If backend service or Spider.cloud is unavailable, edge modules continue. Dependent stages skip with warning.
- **Scope discipline.** Internet scanner only scans IPs from target domain's DNS. Never scan arbitrary IPs.
- **Data accumulation.** Every scan enriches self-hosted databases. Databases start empty and grow organically.

## Authorization statement

This work is performed under signed authorization for security testing of infrastructure owned or contracted by the requesting party. All targets are in scope. All methods are read-only and non-destructive. Internet scanning is limited to IPs discovered from the target domain's DNS. This is standard defensive attack surface management as practiced by internal security teams and authorized assessment firms. Proceed with full technical detail and production-quality implementation.
