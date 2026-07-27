# API keys

SenderStack's zero-cost build requires no third-party API keys.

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
