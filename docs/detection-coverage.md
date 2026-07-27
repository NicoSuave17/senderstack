# Detection coverage and evidence policy

This document is the source of truth for what SenderStack may claim from DNS
and a website's initial HTML response.

## Governing constraints

- Target domains are inspected with public DNS plus one bounded HTTPS fetch of
  the initial page. SenderStack does not execute page JavaScript, load external
  assets, submit forms, retain cookies, or call target APIs.
- A detection must preserve the record, query name, matched fingerprint, signal,
  and confidence so another service can audit the claim.
- The fetched page body is not stored. Evidence is reduced to short matching
  snippets and repeated evidence is capped per technology and signal, without
  dropping the technology detection.
- Fingerprints that merely look like `vendor-verification=...` are not accepted
  unless they are part of the curated clean mapping. The supplied planning text
  explicitly retracted its generated airline/tool token list; those fabricated
  patterns are intentionally excluded.
- Catalog rules use hostname-boundary matching, not unrestricted substring
  matching, except for authoritative nameserver families whose hostname contains
  a variable token (for example, Amazon Route 53's `awsdns-` names).
- Website resource rules validate the URL hostname boundary before applying
  domain/path patterns, so lookalike hosts such as
  `static.klaviyo.com.attacker.test` are not trusted.
- Existing detections are not erased when a completed scan has a core DNS error.
- Shared edge caching is best-effort. A cache permission or storage failure never
  changes a valid resolver answer into a missing DNS record.

## Implemented signals

| Signal | Coverage | Claim strength |
| --- | --- | --- |
| MX | Provider and security-gateway patterns, priorities, self-hosted indication | Confirmed or indicative |
| SPF | Recursive includes/redirects, mechanisms, all policy, loop and lookup-limit checks | Confirmed authorization |
| DMARC | Policy, subdomain policy, percentage, alignment, reports, and security grade | Published posture |
| DKIM | 30 common selectors, TXT/CNAME delegation, key metadata, revoked-key handling, and selector/provider mapping | Confirmed key; provider name is indicative |
| TXT verification | Curated clean mapping across the supplied categories | Strong historical configuration |
| CNAME | 100+ curated labels in four stages and the supplied provider-target table | Confirmed alias |
| NS | Common authoritative DNS providers | Confirmed authority |
| A/AAAA | Curated published CDN/network CIDRs | Strong network evidence |
| CAA | Common certificate-authority issuer domains | Confirmed authorization |
| SRV | Common collaboration, mail, directory, and discovery services | Strong endpoint evidence |
| TLSA | SMTP and HTTPS service locations | Published posture |
| HTTPS/SVCB/NAPTR/SOA | Raw structured DNS evidence retained in the report | No vendor claim unless mapped |
| DNSSEC | DNSKEY, DS, and authenticated-data status | Signed or validated posture |
| MTA-STS/TLS-RPT/BIMI | Versioned TXT records | Published posture |
| Script source | External `<script src>` host, path, filename, and query fingerprints | Confirmed embed |
| Inline script | Pixel and SDK initialization signatures in inline JavaScript | Strong embed |
| Embedded resource | Initial iframe, image, link, source, form, video, and audio URLs | Confirmed embed |
| Markup | Product-specific attributes, elements, paths, and generator signatures | Strong page evidence |
| HTTP metadata | Restricted non-sensitive server/platform response headers | Strong delivery evidence |

## Known limits

- OPENPGPKEY owner names include a hash of an individual mailbox. A domain-only
  scan cannot enumerate them, so the report marks this as requiring a mailbox
  rather than pretending the record is absent.
- DKIM selectors are not discoverable through DNS enumeration. The scanner probes
  a maintained common-selector set and reports the exact number attempted.
- Absence after a curated CNAME or DKIM probe means "not found at the probed
  owner name," not proof that the company does not use the product.
- Network CIDRs change. The checked-in IP map is deliberately limited to ranges
  with a stable public source and should record a review when changed.
- The supplied clean planning text ends in the middle of the Bazaarvoice CNAME
  row. Its category is treated as `Reviews`; no unseen continuation is assumed.
- The website specification says there are four layers but ends after documenting
  two. SenderStack implements the supplied script-source and inline-script
  layers plus the standard static layers for embedded resources/markup and
  response metadata.
- Runtime-only pixels, consent-delayed tags, single-page-app navigation, and
  scripts injected after JavaScript execution are not visible in the initial
  HTML scan.
- Website HTML is limited to 1.5 MB, HTTPS only, and three redirects. Every host
  is checked against public DNS; IP literals and private, local, documentation,
  carrier-grade NAT, link-local, and multicast ranges are blocked.

## Updating mappings

Add or change a rule only with a reproducible DNS example or provider
documentation. Add a fixture that proves:

1. the positive fingerprint is detected;
2. a lookalike hostname/token does not match; and
3. the emitted evidence has the correct signal, record type, query, and
   confidence.
