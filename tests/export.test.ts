import assert from "node:assert/strict";
import test from "node:test";
import {
  createDomainJsonExport,
  createInventoryJsonExport,
  domainToCsv,
} from "../lib/export";
import type {
  DomainInventoryItem,
  InventoryResponse,
} from "../lib/inventory";
import type { ReconResult } from "../lib/recon/types";

const checkedAt = "2026-07-27T05:10:00.000Z";

const recon = {
  businessProfile: {
    businessModel: ["SaaS"],
    companyStage: "growth",
    customerType: "B2B",
    hiringStatus: "unknown",
    keyVendors: ["Example Analytics"],
    targetMarkets: ["business"],
    techSophistication: "high",
  },
  changes: [
    {
      changeType: "subdomain",
      description: "admin.example.com was first observed.",
    },
  ],
  checkedAt,
  checkedDomain: "example.com",
  coverage: {
    completedStages: ["foundation", "website", "ct"],
    ctSubdomainsDiscovered: 1,
    dkimSelectorsProbed: 1,
    dnsBruteLabelsAttempted: 10,
    pathsProbed: 1,
    publicSourcesQueried: 2,
    requestedStages: 3,
    subdomainsProbed: 1,
    unknownFingerprintsCaptured: 0,
  },
  dnssec: {
    authenticatedData: false,
    dnskeyRecords: [],
    dsRecords: [],
    status: "insecure",
  },
  error: null,
  lookupCount: 8,
  mailSecurity: {
    bimi: null,
    dkim: [],
    dmarc: {
      adkim: "relaxed",
      aspf: "relaxed",
      enabled: true,
      fo: [],
      np: null,
      pct: 100,
      policy: "reject",
      record: "v=DMARC1; p=reject",
      rua: [],
      ruf: [],
      security: "strict",
      subdomainPolicy: null,
    },
    mtaSts: null,
    openPgpKey: {
      explanation: "A mailbox is required to probe a WKD key.",
      status: "requires_mailbox",
    },
    tlsRpt: null,
    tlsa: [],
  },
  maturityAssessment: {
    devopsMaturity: "standard",
    dnsMaturity: "modern",
    emailMaturity: "standard",
    hostingMaturity: "cloud",
    overallMaturity: "growth",
    securityMaturity: "developing",
    signals: ["Managed DNS and strict DMARC are published."],
  },
  publicIntelligence: {
    asns: [
      {
        asn: "AS64500",
        classification: "company",
        orgName: "Example Network",
        prefix: "203.0.113.0/24",
        sourceIp: "203.0.113.10",
      },
    ],
    certificates: [],
    historicalUrls: [],
    passiveDns: [
      {
        currentlyPresent: false,
        firstSeen: "2026-06-01T00:00:00.000Z",
        hostname: "old.example.com",
        lastSeen: "2026-06-30T00:00:00.000Z",
        recordType: "A",
        sources: ["foundation"],
        ttl: 300,
        value: "192.0.2.5",
      },
    ],
    packages: [],
    relatedDomains: [
      {
        analyticsId: "GTM-TEST123",
        analyticsType: "Google Tag Manager",
        confidence: "indicative",
        domain: "example-brand.com",
        explanation:
          "The saved domain published the same analytics identifier.",
        firstSeen: "2026-06-01T00:00:00.000Z",
        lastSeen: checkedAt,
      },
    ],
    subdomains: [
      {
        addresses: ["203.0.113.10"],
        cname: null,
        firstSeen: "2025-01-01T00:00:00.000Z",
        hostname: "admin.example.com",
        lastSeen: checkedAt,
        sensitive: true,
        source: "ct",
      },
    ],
    subdomainHistory: [
      {
        currentlyPresent: true,
        firstSeen: "2025-01-01T00:00:00.000Z",
        hostname: "admin.example.com",
        lastSeen: checkedAt,
        rootDomain: "example.com",
        sources: ["ct"],
      },
    ],
    technologyHistory: [
      {
        active: false,
        evidence: [],
        firstSeen: "2026-06-01T00:00:00.000Z",
        lastSeen: "2026-06-30T00:00:00.000Z",
        source: "customer-scan",
        technologyId: "legacy-analytics",
        technologyName: "Legacy Analytics",
      },
    ],
    unknownFingerprints: [],
    vulnerabilities: [],
    web: {
      analyticsIds: ["GTM-TEST123"],
      apiEndpoints: ["/api/public"],
      apiSurface: [
        {
          authHints: ["Authorization header: Authorization"],
          confidence: "strong",
          firstParty: true,
          firstSeenAt: "2026-07-01T00:00:00.000Z",
          host: "example.com",
          lastSeenAt: checkedAt,
          method: "POST",
          protocol: "http",
          request: {
            contentTypes: ["application/json"],
            fields: [
              {
                location: "body",
                name: "email",
                required: true,
                type: "string:email",
              },
            ],
            headerNames: ["Authorization"],
            queryParameters: [],
          },
          response: {
            contentTypes: ["application/json"],
            fields: [
              {
                location: "response",
                name: "id",
                required: false,
                type: "string",
              },
            ],
            statusCodes: ["201"],
          },
          sensitiveValuesRedacted: true,
          sources: [
            {
              detail: "fetch() request",
              lineNumber: 12,
              sourceType: "javascript",
              sourceUrl: "https://example.com/app.js",
            },
          ],
          urlTemplate: "https://example.com/api/public",
        },
      ],
      cookieNames: ["visitor_id"],
      faviconHash: null,
      headers: { server: 'Example "Edge"' },
      hreflangs: [],
      metadata: { description: "Example site" },
      paths: [
        {
          contentType: "text/html",
          path: "/admin/",
          statusCode: 401,
        },
      ],
      robotsPaths: [],
      scannedPages: [
        "https://example.com/",
        "https://example.com/pricing",
      ],
      scriptSources: ["https://cdn.example.test/analytics.js"],
      sitemapUrls: [],
      jsAnalysis: {
        attemptedScriptCount: 2,
        bytesInspected: 4096,
        discoveredImportCount: 1,
        entryScriptCount: 1,
        fetchedScriptCount: 2,
        maxDepthReached: 1,
        resourceLimit: 16,
        scannedUrls: [
          "https://cdn.example.test/analytics.js",
          "https://cdn.example.test/chunk.js",
        ],
        sourceMapCount: 0,
        truncated: false,
      },
    },
    whois: null,
  },
  records: {
    foundation: [
      {
        authenticatedData: false,
        authorityRecords: [],
        name: "example.com",
        records: [
          {
            data: "203.0.113.10",
            name: "example.com",
            ttl: 300,
            type: "A",
          },
        ],
        responseCode: 0,
        type: "A",
      },
    ],
    probedCnames: [],
    srv: [],
  },
  schemaVersion: 6,
  securityPosture: {
    dnsSecurity: { findings: ["DNSSEC is not validated."], grade: "C" },
    emailSecurity: { findings: ["DMARC rejects failures."], grade: "A" },
    infrastructureExposure: {
      findings: ["A sensitive-looking hostname was observed."],
      grade: "C",
    },
    overall: { grade: "B", score: 78 },
    tlsSecurity: { findings: [], grade: "B" },
    webSecurity: { findings: [], grade: "B" },
  },
  spf: {
    checkedDomain: "example.com",
    error: null,
    evaluationLookupCount: 1,
    lookupCount: 1,
    providers: [],
    records: [],
    rootRecord: "v=spf1 -all",
    status: "healthy",
    unmatchedIncludes: [],
    warnings: [],
  },
  spfPosture: {
    a: [],
    allPolicy: "hardfail",
    exists: [],
    ip4: [],
    ip6: [],
    mx: [],
    ptr: false,
    redirect: null,
  },
  status: "warning",
  technologies: [],
  warnings: ["One public source returned a partial response."],
  website: {
    bytesRead: 1024,
    contentType: "text/html",
    embeddedResourceCount: 2,
    error: null,
    finalUrl: "https://example.com/",
    inlineScriptCount: 1,
    pageTitle: "Example",
    redirects: [],
    requestedUrl: "https://example.com/",
    scannedAt: checkedAt,
    scriptSourceCount: 1,
    status: "scanned",
    statusCode: 200,
  },
} satisfies ReconResult;

const domain = {
  addedAt: "2026-07-01T00:00:00.000Z",
  id: "domain-1",
  lastCheckedAt: checkedAt,
  lastError: null,
  lastSuccessAt: checkedAt,
  latestResult: recon,
  lookupCount: 8,
  name: "example.com",
  spfRecord: "v=spf1 -all",
  status: "warning",
  toolCount: 1,
  tools: [
    {
      category: "Analytics",
      description: "Measures public website activity.",
      evidence: [
        {
          confidence: "confirmed",
          match: "GTM-TEST123",
          meaning: 'An exact analytics identifier, including "quotes".',
          query: "https://example.com/",
          recordType: "HTML",
          signal: "inline-script",
          value: "GTM-TEST123",
        },
      ],
      firstSeenAt: "2026-07-01T00:00:00.000Z",
      hasLogin: true,
      homepage: "https://example.test/",
      id: "example-analytics",
      lastSeenAt: checkedAt,
      name: "Example Analytics",
      severity: null,
    },
  ],
  warningCount: 1,
} satisfies DomainInventoryItem;

test("domain JSON export preserves the complete record and export timestamp", () => {
  const exportedAt = "2026-07-27T06:00:00.000Z";
  const payload = createDomainJsonExport(domain, exportedAt);

  assert.equal(payload.exportVersion, 1);
  assert.equal(payload.exportedAt, exportedAt);
  assert.equal(payload.record.latestResult?.checkedDomain, "example.com");
  assert.deepEqual(
    (payload.record.latestResult as ReconResult).publicIntelligence.subdomains,
    recon.publicIntelligence.subdomains,
  );
});

test("inventory JSON export preserves summary and all domain records", () => {
  const inventory: InventoryResponse = {
    canReviewLearning: false,
    domains: [domain],
    summary: {
      domainCount: 1,
      healthyCount: 0,
      learningCandidateCount: 0,
      toolCount: 1,
      warningCount: 1,
    },
  };
  const payload = createInventoryJsonExport(
    inventory,
    "2026-07-27T06:00:00.000Z",
  );

  assert.equal(payload.inventory.domains[0]?.name, "example.com");
  assert.equal(payload.inventory.summary.toolCount, 1);
});

test("CSV export separates categories, includes dates and evidence, and escapes values", () => {
  const csv = domainToCsv(domain);

  assert.match(csv, /"tracking_pixels","Analytics","Example Analytics"/);
  assert.match(csv, /"subdomains_certificates","subdomain","admin\.example\.com"/);
  assert.match(csv, /"email_dns","passive DNS history","old\.example\.com"/);
  assert.match(csv, /example-brand\.com/);
  assert.match(csv, /Legacy Analytics/);
  assert.match(csv, /"security","public path","\/admin\/"/);
  assert.match(
    csv,
    /"website_history","API endpoint","POST https:\/\/example\.com\/api\/public"/,
  );
  assert.match(csv, /Authorization header: Authorization/);
  assert.match(csv, /"Inspected page","https:\/\/example\.com\/pricing"/);
  assert.match(csv, /"JavaScript analysis coverage","Bounded dependency traversal"/);
  assert.match(csv, /"2026-07-01T00:00:00\.000Z"/);
  assert.match(csv, /"2026-07-27T05:10:00\.000Z"/);
  assert.match(csv, /including ""quotes""/);
  assert.match(csv, /Example ""Edge""/);
});
