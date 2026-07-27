# SenderStack

SenderStack turns a public domain into a dated, evidence-backed inventory of
technology, infrastructure, security posture, and business signals. It uses
free public records only; no paid enrichment provider or API key is required.

## Coverage

The scanner combines:

- root DNS, recursive SPF, DMARC, common DKIM, DNSSEC, CAA, SRV, TLSA,
  HTTPS/SVCB, NAPTR, and provider fingerprints;
- 100+ curated service-owner probes plus a 500-label A/AAAA/CNAME discovery
  wordlist;
- Certificate Transparency names and issuance history from crt.sh;
- public ASN, prefix, network, and domain-registration data from RIPE Stat and
  RDAP;
- HTTPS reachability, HSTS/preload, cache-only SSL Labs data, security headers,
  passive WAF signals, cookies, metadata, JSON-LD, robots, sitemap, favicon,
  public paths, APIs, and five bounded JavaScript bundles;
- public Wayback history, exact package-registry associations, and NVD leads for
  observed software versions;
- composite email/web/DNS/TLS/exposure grades, business-profile inference,
  infrastructure maturity, and scan-to-scan change detection; and
- a durable learning queue for unknown DNS, script, header, and cookie
  fingerprints.

Every claim keeps the exact evidence that produced it. Unknown observations are
stored for catalog improvement rather than mislabeled as a provider.

## Intelligence interface and exports

Each saved domain starts with a compact summary of technologies, tracking,
public exposure leads, subdomains, and scan freshness. Detailed evidence is
separated into eight single-open categories:

- Technologies
- Tracking & Pixels
- Exposure & Security
- Subdomains & Certificates
- Email & DNS
- Website & History
- Infrastructure & Registration
- Changes & Scan Context

Every category explains what the data means, why it matters, the evidence
source, and the dates available for the finding. Raw DNS records and long value
lists stay behind nested disclosures so they do not overwhelm the result.
Public-path and CVE correlations are explicitly presented as review leads, not
confirmed vulnerabilities.

Each domain can be exported as complete JSON or a flattened CSV with category,
status, severity, confidence, source, query, meaning, first-seen, last-seen,
checked-at, and raw metadata columns. The inventory toolbar also exports every
saved domain as one complete JSON file.

## Local development

```bash
npm ci
npm run dev
```

Open `http://localhost:3000`. The local Cloudflare runtime creates a
project-local D1 database from the `DB` binding in `.openai/hosting.json`.

## Verification

```bash
npm test
npm run lint
npm run types
```

Tests cover parsing, recursive SPF limits, staged reconnaissance, public-source
fixtures, hostname-boundary rejection, evidence shape, private-network blocking,
500-label coverage, website fingerprints, JSON/CSV export completeness and
escaping, production build output, and product metadata.

## Why scans are staged

Cloudflare Workers Free allows 50 external subrequests per invocation.
SenderStack therefore runs 42 ordered, resumable requests:

1. the original eight DNS, mail, service, and website stages;
2. one Certificate Transparency stage;
3. twenty-two DNS-discovery stages, each resolving at most 23 labels with A and
   AAAA questions (CNAME chains are parsed from those answers);
4. ASN, TLS, deep-web, two path, JavaScript, Wayback, package, RDAP, and CVE
   stages; and
5. one no-network learning stage.

Each stage is idempotent, stores partial state in `recon_scans`, and stays below
46 DNS questions with at most six concurrent resolver connections. Durable
inventory updates only after full coverage.

## API

`POST /api/recon` and `POST /api/domains` share the staged contract.

Start:

```json
{"domain":"example.com","stage":"foundation"}
```

Continue with the returned `scanId` and `nextStage` until `complete` is `true`:

```json
{
  "domain": "example.com",
  "scanId": "<returned scanId>",
  "stage": "spf"
}
```

The final response contains the saved inventory record and a schema-version-4
report. `GET /api/recon?scanId=...` resumes or inspects a session.

`GET /api/learning` returns ranked unknown fingerprints. `POST /api/learning`
accepts an `approve` action with a verified provider name, category, and
description, or a `dismiss` action. Only approved fingerprints are applied to
future scans.

## Durable data

- `domains`, `tools`, `domain_tools`: current dated inventory.
- `checks`, `domain_changes`: immutable scan history and comparisons.
- `recon_scans`: resumable stage state.
- `ct_subdomains`, `domain_asns`, `domain_certificates`, `domain_whois`:
  structured public-intelligence records.
- `fingerprint_observations`, `domain_fingerprint_observations`: ranked,
  evidence-preserving catalog-learning data.

Runtime initialization is defensive and Drizzle migrations are stored under
`drizzle/`.

## Cost and source policy

No runtime API keys are needed. Paid-source integrations such as Shodan,
SecurityTrails, HIBP, DomainTools, WhoisXML, BuiltWith, and commercial passive
DNS are intentionally absent. See
[`docs/detection-coverage.md`](docs/detection-coverage.md) for claim strengths,
limits, and the rule-promotion policy.

## Health

`GET /api/health` verifies the Worker and D1 binding without exposing
configuration values.
