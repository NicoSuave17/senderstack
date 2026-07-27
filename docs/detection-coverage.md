# Detection coverage and evidence policy

This document is the source of truth for what SenderStack may claim from free
public records. The scanner does not depend on paid enrichment providers.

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
  value, plain-language meaning, confidence, and optional severity.
- Exact hostname-boundary matching is required. `vendor.example.attacker.test`
  cannot satisfy a rule for `vendor.example`.
- A shared CDN, ASN, archive URL, package name, or co-occurrence is not treated
  as proof of ownership or product use. The claim explains the limitation.
- Unknown fingerprints are stored as learning observations. They are never
  silently promoted into a provider claim.

## Zero-cost public sources

| Source | Use | Bound |
| --- | --- | --- |
| Cloudflare DNS-over-HTTPS | Root records, mail posture, 100+ service owners, 500-label A/AAAA/CNAME discovery, wildcard and DNSSEC denial records | 46 DNS questions per stage |
| crt.sh | Certificate Transparency names and issuance timeline | 1 request; 1,000 stored names; 21 live resolutions |
| RIPE Stat + RDAP.org | Prefix, ASN, network organization, and registration metadata | 8 source IPs; one domain RDAP lookup |
| HSTS preload API | Browser preload membership | 1 request |
| SSL Labs public API | Cached certificate and TLS grade only; never starts a new scan | 1 cache-only request |
| Public HTTPS site | Initial HTML, headers, cookies, robots, sitemap, favicon, public paths, and five JavaScript bundles | HTTPS only, bounded bytes and redirects |
| Wayback CDX | Historical URLs observed by the public archive | 200 collapsed URLs |
| npm, PyPI, RubyGems, Docker Hub, Maven Central | Exact registry metadata that links back to the scanned domain | 1 exact query per registry |
| NVD | CVE leads for evidence-backed software versions | 2 version queries |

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
| JavaScript / source map | Five public bundles, APIs, analytics IDs, framework/build signatures, redacted key shapes | Strong asset evidence |
| Favicon hash | Local Shodan-compatible MurmurHash3 value | Confirmed local fingerprint; no paid reverse lookup |
| Wayback | Public archive URLs and sensitive historical paths | Confirmed archive observation, not current exposure |
| Package registry | Exact namespace whose metadata contains the scanned domain | Strong association; name-only matches rejected |
| WHOIS/RDAP | Registrar, dates, nameservers, and unredacted organization | Confirmed public registration record |
| CVE | NVD keyword lead for an observed version | Indicative until the deployed component is validated |
| Naming convention | SDLC, internal, CI/CD, monitoring, and remote-access patterns | Indicative purpose |
| Co-occurrence | Explicit rule table with conservative non-product-specific inference | Indicative only |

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

## Known limits

- Public DNS has no global reverse index. SenderStack discovers records beneath
  the supplied domain; it does not promise every unrelated domain associated
  with a company.
- DNS answer and authority sections are stored separately. Negative-response
  SOA/NSEC authority data cannot become a subdomain, DKIM key, or provider
  detection.
- CT omits hosts without certificates. DNS brute force is wordlist-bound.
  Passive DNS and internet-wide port indexes are excluded because useful access
  generally depends on paid or commercially restricted datasets.
- Cloudflare Workers do not expose the live peer certificate or raw TCP.
  Certificate detail comes only from a free cached SSL Labs record when present.
  AXFR and active TLS-version testing are not performed.
- A `HEAD` response can differ from `GET`. Path findings are existence leads,
  not vulnerability claims.
- Runtime-only tags, consent-delayed code, and single-page navigation are not
  visible unless their bundle contains a static signature.
- OPENPGPKEY and arbitrary DKIM selectors cannot be enumerated from a domain
  alone.

## Updating mappings

Add or promote a rule only when a fixture proves:

1. the positive fingerprint is detected;
2. a boundary/token lookalike is rejected; and
3. the emitted evidence has the correct signal, record type, query, match,
   value, and confidence.
