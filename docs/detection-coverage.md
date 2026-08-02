# Detection coverage and evidence policy

This document is the source of truth for what SenderStack may claim from public
records. The core scanner does not depend on paid enrichment providers.
Spider.cloud is an optional, explicitly cost-capped retrieval fallback rather
than a data-enrichment source.

## Governing constraints

- Target infrastructure receives only credential-free HTTPS `GET` or `HEAD`
  requests and public DNS questions. SenderStack does not authenticate, submit
  forms, send attack payloads, execute page JavaScript, or attempt exploitation.
- Every target and redirect hostname is resolved before HTTP access. IP literals
  and private, loopback, link-local, documentation, carrier-grade NAT, multicast,
  and reserved ranges are blocked.
- Responses are bounded by timeout, redirect, and byte limits. External public
  sources retry at most once when their community service is unavailable.
- Every detection keeps its query, record type, signal, matched fingerprint,
  value, plain-language meaning, confidence, optional configuration details,
  and optional severity.
- Exact hostname-boundary matching is required. `vendor.example.attacker.test`
  cannot satisfy a rule for `vendor.example`.
- A shared CDN, ASN, archive URL, package name, or co-occurrence is not treated
  as proof of ownership or product use. The claim explains the limitation.
- Unknown fingerprints are stored as learning observations. They are never
  silently promoted into a provider claim.
- HTML identified as a CAPTCHA, WAF, or browser-verification challenge is
  excluded from technology, script, API, and path evidence.
- Spider-rendered evidence stores normalized URL templates, names, statuses,
  and field shapes only. Raw traffic, response bodies, cookie/token/header
  values, and literal payload values are discarded before stage persistence.
- Deep URL inventory stores same-site URL paths and query-parameter names, not
  sensitive query values. External redirects retain only the public host, path,
  and parameter names; OAuth state and token-like values are discarded before
  persistence.

## Zero-cost public sources

| Source | Use | Bound |
| --- | --- | --- |
| Cloudflare DNS-over-HTTPS | Root records, mail posture, 100+ service owners, 500-label A/AAAA/CNAME discovery, wildcard and DNSSEC denial records | 46 DNS questions per stage |
| crt.sh | Certificate Transparency names and issuance timeline | 1 request; 1,000 stored names; 21 live resolutions |
| RIPE Stat + RDAP.org | Prefix, ASN, network organization, and registration metadata | 8 source IPs; one domain RDAP lookup |
| HSTS preload API | Browser preload membership | 1 request |
| SSL Labs public API | Cached certificate and TLS grade only; never starts a new scan | 1 cache-only request |
| Public HTTPS site | Initial HTML, forms, headers, cookies, robots, sitemap, favicon, public paths, up to three representative same-site pages, bounded JavaScript dependency traversal, and public OpenAPI/Swagger documents | HTTPS only; 3 representative pages; 16 JS resources; 2 MB JS total; import depth 2; 6 API-document requests |
| SenderStack deep URL inventory | Separate direct-HTTPS crawl combining same-site links, pagination, standard and declared sitemap/feed locations, form actions, canonical/alternate URLs, JSON-LD, redirects, JavaScript imports/static routes, service workers, public source maps, framework/web-app manifests, prior SenderStack paths, and bounded public-archive evidence | Free and user-triggered; robots-aware when rules exist; 500 verified pages and depth 6 by default; 1,000 pages, depth 12, 50 sitemap documents, and 5,000 inventory/frontier candidates maximum |
| Spider.cloud `/v1/unblocker` | One JavaScript-rendered homepage only after direct access is classified as blocked; normalized browser network and request-shape evidence | Optional metered fallback; 1 page; 24-hour cache; 100 credits ($0.01) per run/page; no retry; authenticated daily quota |
| Wayback CDX | Historical URLs observed by the public archive | Normal scan: 200 collapsed URLs; deep inventory: one bounded 500-result query only when the normal scan has no archive evidence |
| Common Crawl index | Historical same-site URLs from the latest public monthly index | Deep inventory only; catalog lookup plus one 500-result HTML/status-200 CDX query; failure does not fail the crawl |
| npm, PyPI, RubyGems, Docker Hub, Maven Central | Exact registry metadata that links back to the scanned domain | 1 exact query per registry |
| NVD | CVE leads for evidence-backed software versions | 2 version queries |
| SenderStack D1 history | First-party DNS answers, subdomains, analytics IDs, and technology adoption accumulated from SenderStack scans | Organic coverage only; no purchased passive dataset |
| User-authenticated local GHunt | Public Google identity, Maps, Calendar, Play Games, and activated-service evidence | Runs on the user&apos;s device; Google credentials remain local |

## Implemented signals

| Signal | Coverage | Claim strength |
| --- | --- | --- |
| MX / SPF / DMARC / DKIM | Mail routing, recursive sender authorization, policies, common selectors, reporting, and posture | Confirmed published configuration |
| TXT / CNAME / NS / SRV | Curated provider ownership, aliases, authority, and service targets | Confirmed or strong |
| CT | Boundary-validated SAN/common names, issuance dates, sensitive names, bounded live resolution | Confirmed certificate history; live status separate |
| DNS brute | 500 deterministic labels across 22 Worker-safe stages; A/AAAA answers include CNAME chains; answers identical to the random wildcard baseline are suppressed | Confirmed DNS response after wildcard rejection |
| ASN | RIPE prefix/ASN plus RDAP organization | Strong routing evidence; shared networks are not ownership |
| TTL / IPv6 / CAA | Operational TTL patterns, apex IPv6 posture, issuewild/iodef/absence | Confirmed records with indicative interpretation |
| Wildcard / NSEC | Deterministic non-existent name and authenticated denial records | Confirmed DNS behavior |
| TLS / TLS config | HTTPS reachability, HSTS header/preload, cache-only SSL Labs certificate data | Confirmed response/cache state |
| Header / WAF | Security headers, CSP/HSTS weaknesses, passive edge signatures | Confirmed header; product is strong |
| Cookie | Framework names and missing Secure/HttpOnly/SameSite attributes | Strong framework or confirmed header property |
| robots / sitemap | Public directives and bounded URL inventory | Confirmed file content |
| Path / API / well-known | Distinct 200/401/403 `HEAD` responses compared with a not-found baseline | Strong existence lead; no auth attempted |
| JavaScript / source map | Prioritized entry assets plus resolvable static/dynamic imports, APIs, analytics IDs, framework/build signatures, provider endpoints, SDK configuration, and redacted key shapes | Strong asset evidence; 16 resources, 500 KB each, 2 MB total, depth 2, 4 source-map attempts |
| Structured API surface | HTML forms plus AST analysis of `fetch`, Axios instances, XMLHttpRequest, GraphQL clients, WebSocket, server-sent events, source-map source, and public OpenAPI/Swagger JSON or YAML | Confirmed for published forms/schemas; strong for static calls; indicative for unattached endpoint strings |
| Rendered network | Browser-observed public request URL templates, methods, response status/content type, resource type, header names, query names, and top-level body field names | Confirmed rendered-page observation; values and response bodies are discarded; one-page coverage only |
| Representative pages | Homepage links and sitemap URLs are ranked for distinct pricing, authentication, product, solution, documentation, content, and company page templates | Confirmed static page evidence; same input/final-site hosts only; 3 additional pages |
| Deep URL inventory | Dated pages, API endpoint evidence, and dynamic route patterns classified as live, redirect, protected/blocked, historical-only, discovered, not found, soft 404, or failed; every row retains all discovery sources and crawl depth, plus separate SenderStack and public-archive dates | Confirmed after direct page GET; strong/indicative while unverified; API and dynamic-route patterns are static evidence and are never invoked; `complete` means the known frontier was exhausted within stated limits, never that every private or unlinked route is known |
| Shared provider registry | Signal-specific aliases across DNS, structured metadata, script URLs, JavaScript bodies, cookies, and embedded resources | Confidence is assigned per evidence clause; exact hostname boundaries are enforced |
| Favicon hash | Local Shodan-compatible MurmurHash3 value | Confirmed local fingerprint; no paid reverse lookup |
| Wayback | Public archive URLs and sensitive historical paths | Confirmed archive observation, not current exposure |
| Package registry | Exact namespace whose metadata contains the scanned domain | Strong association; name-only matches rejected |
| WHOIS/RDAP | Registrar, dates, nameservers, and unredacted organization | Confirmed public registration record |
| CVE | NVD keyword lead for an observed version | Indicative until the deployed component is validated |
| Naming convention | SDLC, internal, CI/CD, monitoring, and remote-access patterns | Indicative purpose |
| Co-occurrence | Explicit rule table with conservative non-product-specific inference | Indicative only |
| Passive DNS history | Positive DNS answers recorded at the atomic stage-save boundary with TTL, source, first-seen, and last-seen dates | Confirmed prior observation; current presence is evaluated separately |
| Analytics-ID correlation | Exact public analytics identifiers shared by domains already saved in SenderStack | Indicative operational relationship; never proof of ownership |
| Technology history | First/last observation and current/absent state for catalogued technologies | Confirmed SenderStack observation history |
| Global subdomain history | Names observed across CT, wildcard-filtered DNS discovery, service records, and other saved scan stages | Confirmed source observation; current status shown separately |
| GHunt email identity | Gaia ID, account type, profile media, Google Chat metadata, activated services, Maps counts, Calendar metadata, and Play Games evidence | Confirmed GHunt return from the user-authenticated local bridge |

## First-party historical indexes

The `passive_dns`, `subdomain_index`, `analytics_ids`, `tech_detections`, and
`domain_urls` tables start empty and grow only from exact observations made by
SenderStack. `url_crawl_sessions` and `url_crawl_frontier` retain resumable
coverage and discovery work separately from the ordinary scan stages.
Stage-level DNS and hostname rows are committed in the same D1 batch as the
stage snapshot, so a failed stage cannot leave partial history. Completed scans
then update analytics and technology indexes in the same batch as the durable
inventory record.

Historical-only rows are retained rather than deleted. The interface labels
them separately from records observed in the current scan. Cross-domain
correlation is limited to an exact shared public analytics ID and includes an
explicit statement that the match does not prove common ownership.

Domain change rows are also retained as a dated timeline. A technology,
subdomain, DNS, or posture removal is emitted only when the current scan
successfully covered the source required to make that comparison. Otherwise the
report marks the comparison as withheld.

## Email lookup coverage

Email lookup has exactly one provider: GHunt. SenderStack first verifies that
the user&apos;s local bridge is installed and authenticated, then the browser sends
the address to that bridge. SenderStack receives and stores only the normalized
GHunt result and dates. It does not copy the Android master token, bearer
tokens, cookies, or other Google credentials into the application database.

A GHunt `not-found` response means GHunt could not join the email to a public
Google identity through the surfaces available at check time. It is not proof
that the address or Google account does not exist. Bridge, authentication,
timeout, and Google bot-detection failures are shown as failures and are never
saved as successful empty reports.

## Learning system

Unmapped CNAME, MX, NS, and TXT fingerprints plus script hosts and cookie names
are normalized and stored in `fingerprint_observations`. The join table records
which domains produced each observation and recomputes the number of distinct
domains. This creates a durable, ranked catalog-learning queue.

The queue is intentionally separated from `domain_tools`: observation frequency
is useful for deciding what to research, but frequency does not prove a provider
identity. A new catalog rule still requires a reproducible public example,
provider documentation or equivalent evidence, a lookalike rejection fixture,
and an evidence-shape test.

Before the queue is returned, observations are reconciled against the current
built-in catalogs. Newly recognized records move to a retained `resolved` state
instead of remaining review work. First-party script hosts are also resolved
because a site's own hostname is not a third-party technology fingerprint.
Resolved rows and their domain associations remain in D1 as an audit trail.
The reviewer sees every current observation, its exact sample, and the domains
that produced it; the interface no longer truncates the list to 40 rows.

Provider definitions that span more than one collection layer live in
`lib/recon/provider-registry.ts`. A provider can have independent clauses for
DNS, metadata, resource URLs, JavaScript bundles, and cookies without creating
separate identities. Branded TXT verification patterns use descriptions that
state they prove a configured or historical relationship, not active runtime
use.

### Validated regression cases

- GTME: Astro and Porkbun are identified; PostHog is identified from the
  first-party consent bundle with capture settings and redacted key presence;
  unrelated `ghost` CSS classes do not identify Ghost.
- Followingg: PostHog, Crisp, and React are identified from the fetched entry
  bundle and imported dependencies.
- OneTrust and Splide are identified from exact third-party resource hosts or
  package paths.
- Tailwind CSS is identified from its official runtime or an explicit compiled
  stylesheet path.
- Provider hostname lookalikes beneath an attacker-controlled parent domain are
  rejected.
- A provider present only on a representative pricing page is retained, while
  off-site sitemap URLs and non-page assets are rejected.
- JavaScript traversal stops at its resource, byte, depth, or shared stage
  subrequest budget and reports incomplete coverage instead of implying a clean
  absence.
- Public API evidence retains the URL template, method, protocol, first/third
  party classification, request and response field names/types, content types,
  status codes, authentication hints, source URL/line, confidence, first-seen,
  and last-checked dates. Query values, headers values, cookies, credentials,
  examples, and literal payload values are discarded before storage.

## Known limits

- Public DNS has no global reverse index. SenderStack discovers records beneath
  the supplied domain; it does not promise every unrelated domain associated
  with a company.
- DNS answer and authority sections are stored separately. Negative-response
  SOA/NSEC authority data cannot become a subdomain, DKIM key, or provider
  detection.
- CT omits hosts without certificates. DNS brute force is wordlist-bound.
  SenderStack's passive DNS is a first-party history of its own scans, not an
  internet-wide database. It cannot reveal observations made before the index
  was deployed or names that no SenderStack scan queried.
- Cloudflare Workers do not expose the live peer certificate or raw TCP.
  Certificate detail comes only from a free cached SSL Labs record when present.
  AXFR and active TLS-version testing are not performed.
- A `HEAD` response can differ from `GET`. Path findings are existence leads,
  not vulnerability claims.
- Runtime-only tags, consent-delayed code, computed chunk URLs, import-map-only
  bare specifiers, and single-page navigation are not visible unless a retained
  page or inspected bundle contains a static signature.
- Spider rendering covers one initial public page and its load-time network
  activity. It does not click consent controls, log in, navigate the SPA,
  crawl the site, take screenshots, run search, or guarantee every conditional
  tag. A disabled, failed, or quota-blocked fallback is an unavailable source,
  not a clean absence.
- JavaScript configuration details describe only the inspected public asset.
  They do not prove which events actually reached a provider or how downstream
  data is retained.
- The API inventory is the public client-side surface, not a server-wide route
  list. Server-only, authenticated, role-gated, feature-flagged, mobile-only,
  geographically conditional, and unused operations cannot be guaranteed from
  public website assets. SenderStack never replays a discovered request,
  submits a form, performs GraphQL introspection, or guesses payload values.
- Representative pages are selected deterministically from public homepage
  links and the root sitemap. They improve template diversity but are not a
  complete site crawl. The separate deep URL inventory broadens coverage with
  standard and declared sitemaps/feeds, breadth-first links, static JavaScript
  and source-map routes, manifests, prior crawl evidence, and bounded public
  archives. A missing robots.txt is treated as no published restriction and
  does not disable these other sources. The inventory still
  cannot discover private, authenticated, role-gated, feature-flagged,
  geographically conditional, orphaned, or purely server-side routes. A source
  may also block direct HTTPS even when a browser can render it; the deep crawl
  does not spend Spider credits to bypass that block.
- Public archives are incomplete historical indexes, not a live site map.
  Archive-only candidates are queued at low priority and are current-state
  checked only when the remaining page budget and robots rules permit. Common
  Crawl and Wayback can rate-limit or be unavailable without invalidating
  evidence collected from the target site itself.
- OPENPGPKEY and arbitrary DKIM selectors cannot be enumerated from a domain
  alone.
- GHunt depends on undocumented Google surfaces that can change, rate-limit, or
  trigger bot detection. A completed `not-found` lookup is not proof that an
  address has no Google account or other public exposure.

## Updating mappings

Add or promote a rule only when a fixture proves:

1. the positive fingerprint is detected;
2. a boundary/token lookalike is rejected; and
3. the emitted evidence has the correct signal, record type, query, match,
   value, and confidence.

The reporting rules for complete, partial, unavailable, and not-configured
sources are defined in [`reporting-contract.md`](reporting-contract.md).
