"use client";

import { useMemo, useState } from "react";
import {
  createDomainJsonExport,
  createInventoryJsonExport,
  domainToCsv,
} from "@/lib/export";
import type {
  DomainInventoryItem,
  InventoryResponse,
  InventoryTool,
} from "@/lib/inventory";
import type {
  ApiEndpointEvidence,
  DnsQueryResult,
  DiscoveredHost,
  Grade,
  ReconResult,
  TechnologyEvidence,
} from "@/lib/recon/types";
import type { SpfEvidence } from "@/lib/spf/catalog";
import type { SpfResolution } from "@/lib/spf/resolver";
import {
  buildExecutiveFindings,
  groupWarnings,
  summarizeDnsCoverage,
  summarizeScriptHosts,
} from "@/lib/reporting";
import { UrlInventoryPanel } from "./UrlInventoryPanel";

type SectionId =
  | "technologies"
  | "tracking"
  | "exposure"
  | "subdomains"
  | "email"
  | "website"
  | "infrastructure"
  | "changes";

type SectionDefinition = {
  count: number | null;
  id: SectionId;
  label: string;
  note: string;
};

const TRACKING_CATEGORIES = new Set([
  "A/B testing",
  "Advertising",
  "Analytics",
  "Personalization",
]);

const TRACKING_SIGNALS = new Set([
  "embedded-resource",
  "inline-script",
  "script-src",
]);

export function InventoryExportButton({
  inventory,
}: {
  inventory: InventoryResponse;
}) {
  return (
    <button
      className="export-button inventory-export"
      onClick={() =>
        downloadFile(
          `senderstack-inventory-${dateSlug(new Date())}.json`,
          JSON.stringify(createInventoryJsonExport(inventory), null, 2),
          "application/json",
        )
      }
      type="button"
    >
      <span aria-hidden="true">↓</span>
      Export all JSON
    </button>
  );
}

export function DomainExportActions({
  domain,
}: {
  domain: DomainInventoryItem;
}) {
  return (
    <div className="export-actions" aria-label={`Export ${domain.name}`}>
      <button
        className="export-button"
        onClick={() =>
          downloadFile(
            `${safeFileName(domain.name)}-senderstack.json`,
            JSON.stringify(createDomainJsonExport(domain), null, 2),
            "application/json",
          )
        }
        type="button"
      >
        <span aria-hidden="true">↓</span>
        JSON
      </button>
      <button
        className="export-button"
        onClick={() =>
          downloadFile(
            `${safeFileName(domain.name)}-senderstack.csv`,
            domainToCsv(domain),
            "text/csv;charset=utf-8",
          )
        }
        type="button"
      >
        <span aria-hidden="true">↓</span>
        CSV
      </button>
    </div>
  );
}

export function DomainIntelligence({
  domain,
  result,
  spf,
}: {
  domain: DomainInventoryItem;
  result: ReconResult | null;
  spf: SpfResolution | null;
}) {
  const [activeSection, setActiveSection] = useState<SectionId | null>(null);
  const current =
    result && result.schemaVersion >= 4 ? result : null;
  const trackingTools = useMemo(
    () => domain.tools.filter(isTrackingTool),
    [domain.tools],
  );
  const securityTools = useMemo(
    () => domain.tools.filter((tool) => tool.category === "Security"),
    [domain.tools],
  );
  const technologyTools = useMemo(
    () =>
      domain.tools.filter(
        (tool) => !isTrackingTool(tool) && tool.category !== "Security",
      ),
    [domain.tools],
  );
  const web = current?.publicIntelligence.web;
  const apiSurfaceCount =
    web?.apiSurface?.length ?? web?.apiEndpoints.length ?? 0;
  const exposedCount =
    (web?.paths.length ?? 0) +
    (current?.publicIntelligence.vulnerabilities.length ?? 0) +
    (current?.publicIntelligence.subdomains.filter((host) => host.sensitive)
      .length ?? 0);
  const websiteCount = current
    ? apiSurfaceCount +
      (web?.cookieNames.length ?? 0) +
      (web?.scriptSources.length ?? 0) +
      current.publicIntelligence.historicalUrls.length
    : result?.website
      ? 1
      : 0;
  const mailCount = result
    ? result.records.foundation.reduce(
        (count, query) => count + query.records.length,
        0,
      )
    : domain.spfRecord
      ? 1
      : 0;
  const infrastructureCount = current
    ? current.publicIntelligence.asns.length +
      current.publicIntelligence.certificates.length +
      current.publicIntelligence.packages.length +
      (current.publicIntelligence.whois ? 1 : 0)
    : 0;
  const changesCount = current
    ? current.changes.length +
      current.warnings.length +
      current.publicIntelligence.unknownFingerprints.length
    : result?.warnings.length ?? 0;

  const sections: SectionDefinition[] = [
    {
      count: technologyTools.length,
      id: "technologies",
      label: "Technologies",
      note: "Software and service providers",
    },
    {
      count:
        trackingTools.length +
        (current?.publicIntelligence.web.analyticsIds.length ?? 0) +
        (current?.publicIntelligence.relatedDomains?.length ?? 0),
      id: "tracking",
      label: "Tracking & Pixels",
      note: "Analytics, ads, and identifiers",
    },
    {
      count: exposedCount + securityTools.length,
      id: "exposure",
      label: "Exposure & Security",
      note: "Public paths and security leads",
    },
    {
      count:
        current?.publicIntelligence.subdomainHistory?.length ??
        current?.publicIntelligence.subdomains.length ??
        0,
      id: "subdomains",
      label: "Subdomains & Certificates",
      note: "Discovered hosts and TLS identity",
    },
    {
      count: mailCount,
      id: "email",
      label: "Email & DNS",
      note: "Mail controls and raw records",
    },
    {
      count: websiteCount,
      id: "website",
      label: "Website & History",
      note: "Live page signals and archives",
    },
    {
      count: infrastructureCount,
      id: "infrastructure",
      label: "Infrastructure & Registration",
      note: "Networks, ownership, and packages",
    },
    {
      count: changesCount,
      id: "changes",
      label: "Changes & Scan Context",
      note: "Freshness, coverage, and caveats",
    },
  ];

  return (
    <div className="domain-intelligence">
      <div className="intelligence-glance" aria-label="Intelligence at a glance">
        <GlanceCard
          label="Technologies"
          note="software and service providers"
          value={technologyTools.length}
        />
        <GlanceCard
          label="Tracking"
          note="tools and public IDs"
          value={
            trackingTools.length +
            (current?.publicIntelligence.web.analyticsIds.length ?? 0)
          }
        />
        <GlanceCard
          label="Exposed surfaces"
          note="leads to review, not confirmed flaws"
          value={exposedCount}
        />
        <GlanceCard
          label="Subdomains"
          note="from public sources"
          value={current?.publicIntelligence.subdomains.length ?? 0}
        />
        <GlanceCard
          label="Freshness"
          note="most recent completed check"
          value={formatDateShort(domain.lastCheckedAt)}
        />
      </div>

      {current ? (
        <ExecutiveSummary result={current} />
      ) : (
        <div className="report-generation-note">
          <strong>Recheck recommended</strong>
          <span>
            This saved result predates the current reporting model. Recheck the
            domain to collect comparable evidence, coverage, and change context.
          </span>
        </div>
      )}

      <div className="intelligence-browser">
        <div className="intelligence-browser-heading">
          <div>
            <strong>Explore the evidence</strong>
            <span>Open one category at a time for meaning, proof, and dates.</span>
          </div>
          <span>{domain.lookupCount} public DNS questions</span>
        </div>
        <div className="intelligence-nav">
          {sections.map((section) => {
            const expanded = activeSection === section.id;
            return (
              <button
                aria-controls={`${domain.id}-${section.id}-panel`}
                aria-expanded={expanded}
                className={
                  expanded
                    ? "intelligence-tab intelligence-tab-active"
                    : "intelligence-tab"
                }
                key={section.id}
                onClick={() =>
                  setActiveSection((currentSection) =>
                    currentSection === section.id ? null : section.id,
                  )
                }
                type="button"
              >
                <span>
                  <strong>{section.label}</strong>
                  <small>{section.note}</small>
                </span>
                <span className="intelligence-tab-count">
                  {section.count ?? "—"}
                  <span aria-hidden="true">{expanded ? "−" : "+"}</span>
                </span>
              </button>
            );
          })}
        </div>

        {activeSection ? (
          <section
            className="intelligence-panel"
            id={`${domain.id}-${activeSection}-panel`}
          >
            {activeSection === "technologies" ? (
              <TechnologiesPanel result={current} tools={technologyTools} />
            ) : null}
            {activeSection === "tracking" ? (
              <TrackingPanel result={current} tools={trackingTools} />
            ) : null}
            {activeSection === "exposure" ? (
              <ExposurePanel result={current} tools={securityTools} />
            ) : null}
            {activeSection === "subdomains" ? (
              <SubdomainsPanel result={current} />
            ) : null}
            {activeSection === "email" ? (
              <EmailDnsPanel
                domain={domain}
                result={result}
                spf={spf}
              />
            ) : null}
            {activeSection === "website" ? (
              <WebsitePanel domain={domain.name} result={result} />
            ) : null}
            {activeSection === "infrastructure" ? (
              <InfrastructurePanel result={current} />
            ) : null}
            {activeSection === "changes" ? (
              <ChangesPanel domain={domain} result={result} />
            ) : null}
          </section>
        ) : (
          <p className="intelligence-prompt">
            Select a category to inspect its findings without expanding the entire
            scan.
          </p>
        )}
      </div>
    </div>
  );
}

function GlanceCard({
  label,
  note,
  value,
}: {
  label: string;
  note: string;
  value: number | string;
}) {
  return (
    <div className="glance-card">
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{note}</small>
    </div>
  );
}

function ExecutiveSummary({ result }: { result: ReconResult }) {
  const findings = buildExecutiveFindings(result);
  const warningGroups = groupWarnings(result.warnings);
  const collectionNotes =
    warningGroups.find((group) => group.category === "collection")?.items
      .length ?? 0;
  const configurationNotes =
    warningGroups.find((group) => group.category === "configuration")?.items
      .length ?? 0;
  return (
    <section className="report-summary" aria-label="Report summary">
      <div className="report-summary-heading">
        <div>
          <span className="eyebrow">Evidence-led summary</span>
          <h4>What deserves attention first</h4>
          <p>
            Findings are ordered by severity and separated from collection
            limits. Every claim below links back to retained public evidence.
          </p>
        </div>
        <div className="summary-grade">
          <span>Overall security</span>
          <strong>{result.securityPosture.overall.grade}</strong>
          <small>{result.securityPosture.overall.score}/100</small>
        </div>
      </div>
      <div className="summary-health-strip">
        <span>
          <strong>{findings.length}</strong> interpreted findings
        </span>
        <span>
          <strong>{configurationNotes}</strong> configuration notes
        </span>
        <span>
          <strong>{collectionNotes}</strong> source availability notes
        </span>
        <span>
          <strong>{result.changes.length}</strong> comparable changes
        </span>
      </div>
      {findings.length > 0 ? (
        <div className="summary-findings">
          {findings.slice(0, 5).map((finding) => (
            <article
              className={`summary-finding summary-finding-${finding.severity}`}
              key={finding.id}
            >
              <div>
                <span>{finding.category}</span>
                <span>{finding.confidence}</span>
              </div>
              <h5>{finding.title}</h5>
              <p>{finding.summary}</p>
              {finding.action ? <small>{finding.action}</small> : null}
            </article>
          ))}
        </div>
      ) : (
        <EmptyFinding>
          No material issue was synthesized from the retained evidence.
        </EmptyFinding>
      )}
    </section>
  );
}

function PanelIntro({
  meaning,
  title,
  why,
}: {
  meaning: string;
  title: string;
  why: string;
}) {
  return (
    <div className="insight-intro">
      <div>
        <span>What this tells you</span>
        <h4>{title}</h4>
        <p>{meaning}</p>
      </div>
      <div>
        <span>Why it matters</span>
        <p>{why}</p>
      </div>
    </div>
  );
}

function TechnologiesPanel({
  result,
  tools,
}: {
  result: ReconResult | null;
  tools: InventoryTool[];
}) {
  const history = result?.publicIntelligence.technologyHistory ?? [];
  return (
    <>
      <PanelIntro
        meaning="Providers inferred from exact public DNS, email, webpage, TLS, or registry evidence. Each finding includes the signal that caused the match."
        title="The public technology footprint"
        why="This reveals the systems a company likely operates or has configured. It is evidence of a relationship, not proof that every product is actively used."
      />
      <ToolList
        empty="No catalogued non-tracking technology was identified in this scan."
        tools={tools}
      />
      {history.length > 0 ? (
        <div className="evidence-group">
          <DataDisclosure
            count={history.length}
            label="Technology and finding history"
          >
            <div className="finding-list compact-finding-list">
              {history.map((item) => (
                <div className="data-row" key={item.technologyId}>
                  <div>
                    <strong>{item.technologyName}</strong>
                    <span>
                      First seen {formatDateShort(item.firstSeen)} · Last seen{" "}
                      {formatDateShort(item.lastSeen)}
                    </span>
                  </div>
                  <div>
                    <span
                      className={
                        item.active
                          ? "source-pill"
                          : "source-pill source-pill-warn"
                      }
                    >
                      {item.active ? "observed now" : "historical only"}
                    </span>
                    <small>{historySourceLabel(item.source)}</small>
                  </div>
                </div>
              ))}
            </div>
          </DataDisclosure>
        </div>
      ) : null}
    </>
  );
}

function TrackingPanel({
  result,
  tools,
}: {
  result: ReconResult | null;
  tools: InventoryTool[];
}) {
  const web = result?.publicIntelligence.web;
  const related = result?.publicIntelligence.relatedDomains ?? [];
  return (
    <>
      <PanelIntro
        meaning="Analytics, advertising, testing, and personalization systems observed in public page code, scripts, cookies, or DNS."
        title="Measurement and audience technology"
        why="These signals show how the site measures visitors or activates audiences. A public ID can identify an account or container, but not the data collected inside it."
      />
      <ToolList
        empty="No catalogued tracking or pixel provider was identified."
        tools={tools}
      />
      {web ? (
        <div className="evidence-group">
          <SectionTitle
            count={web.analyticsIds.length}
            title="Public analytics and pixel identifiers"
          />
          {web.analyticsIds.length > 0 ? (
            <div className="token-grid">
              {web.analyticsIds.map((id) => (
                <code key={id}>{id}</code>
              ))}
            </div>
          ) : (
            <EmptyFinding>
              No public analytics container or pixel IDs were extracted.
            </EmptyFinding>
          )}
          <DataDisclosure
            count={web.cookieNames.length}
            label="Observed cookie names"
          >
            <StringList
              empty="No cookie names were available in the public response."
              values={web.cookieNames}
            />
          </DataDisclosure>
          <DataDisclosure
            count={web.scriptSources.length}
            label="External script sources"
          >
            <StringList
              empty="No external script sources were extracted."
              values={web.scriptSources}
            />
          </DataDisclosure>
          <DataDisclosure
            count={related.length}
            label="Domains sharing an exact public analytics ID"
          >
            {related.length > 0 ? (
              <div className="finding-list compact-finding-list">
                {related.map((item) => (
                  <div
                    className="data-row"
                    key={`${item.domain}-${item.analyticsId}`}
                  >
                    <div>
                      <strong>{item.domain}</strong>
                      <code>{item.analyticsId}</code>
                      <span>{item.explanation}</span>
                    </div>
                    <div>
                      <span className="source-pill">{item.confidence}</span>
                      <small>
                        Seen {formatDateShort(item.firstSeen)} –{" "}
                        {formatDateShort(item.lastSeen)}
                      </small>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyFinding>
                No other saved domain has published the same analytics
                identifier. SenderStack does not guess related domains.
              </EmptyFinding>
            )}
          </DataDisclosure>
        </div>
      ) : null}
    </>
  );
}

function ExposurePanel({
  result,
  tools,
}: {
  result: ReconResult | null;
  tools: InventoryTool[];
}) {
  const paths = result?.publicIntelligence.web.paths ?? [];
  const vulnerabilities = result?.publicIntelligence.vulnerabilities ?? [];
  const sensitiveHosts =
    result?.publicIntelligence.subdomains.filter((host) => host.sensitive) ?? [];
  return (
    <>
      <PanelIntro
        meaning="Curated public-path responses, security products, sensitive-looking hostnames, and version-to-CVE correlations that deserve review."
        title="Publicly observable security surface"
        why="A 200 response means content was reachable; 401 or 403 means an access control responded. Those statuses are leads, not automatic vulnerabilities."
      />
      {result ? <SecurityPostureDetails result={result} /> : null}
      <ToolList
        empty="No catalogued security product was identified."
        tools={tools}
      />
      <div className="evidence-group">
        <SectionTitle count={paths.length} title="Public path responses" />
        {paths.length > 0 ? (
          <div className="finding-list compact-finding-list">
            {paths.map((path) => (
              <div className="data-row path-row" key={`${path.path}-${path.statusCode}`}>
                <div>
                  <code>{path.path}</code>
                  <span>{pathMeaning(path.statusCode)}</span>
                </div>
                <div>
                  <StatusPill status={path.statusCode} />
                  <small>{path.contentType ?? "content type unknown"}</small>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyFinding>No curated path response was retained.</EmptyFinding>
        )}
      </div>
      <div className="evidence-group">
        <SectionTitle
          count={vulnerabilities.length}
          title="Potential vulnerability correlations"
        />
        {vulnerabilities.length > 0 ? (
          <div className="finding-list">
            {vulnerabilities.map((item) => (
              <article className="finding-card" key={item.cveId}>
                <div className="finding-title">
                  <div>
                    <span className="eyebrow">{item.matchedTechnology}</span>
                    <h5>{item.cveId}</h5>
                  </div>
                  <span className="severity-pill">
                    CVSS {item.cvssScore ?? "unknown"}
                  </span>
                </div>
                <p>{item.description}</p>
                <small>
                  Correlated from an observed version. Verify the deployed version
                  and configuration before treating this as affected.
                </small>
              </article>
            ))}
          </div>
        ) : (
          <EmptyFinding>
            No public version signal was correlated to a known CVE.
          </EmptyFinding>
        )}
      </div>
      <div className="evidence-group">
        <SectionTitle
          count={sensitiveHosts.length}
          title="Sensitive-looking hostnames"
        />
        {sensitiveHosts.length > 0 ? (
          <HostList hosts={sensitiveHosts} />
        ) : (
          <EmptyFinding>
            No discovered hostname matched the scanner’s sensitive naming rules.
          </EmptyFinding>
        )}
      </div>
    </>
  );
}

function SecurityPostureDetails({ result }: { result: ReconResult }) {
  const sections = [
    {
      findings: result.securityPosture.emailSecurity.findings,
      grade: result.securityPosture.emailSecurity.grade,
      label: "Email authentication",
    },
    {
      findings: result.securityPosture.dnsSecurity.findings,
      grade: result.securityPosture.dnsSecurity.grade,
      label: "DNS security",
    },
    {
      findings: result.securityPosture.webSecurity.findings,
      grade: result.securityPosture.webSecurity.grade,
      label: "Web headers",
    },
    {
      findings: result.securityPosture.tlsSecurity.findings,
      grade: result.securityPosture.tlsSecurity.grade,
      label: "TLS security",
    },
    {
      findings: result.securityPosture.infrastructureExposure.findings,
      grade: result.securityPosture.infrastructureExposure.grade,
      label: "Public exposure",
    },
  ];
  return (
    <div className="evidence-group">
      <SectionTitle title="Security grades and underlying findings" />
      <div className="security-posture-grid">
        {sections.map((section) => (
          <article className="posture-detail" key={section.label}>
            <div>
              <h5>{section.label}</h5>
              <span
                className={`grade-pill grade-${gradeTone(section.grade)}`}
              >
                {section.grade}
              </span>
            </div>
            {section.findings.length > 0 ? (
              <ul>
                {section.findings.map((finding) => (
                  <li key={finding}>{finding}</li>
                ))}
              </ul>
            ) : (
              <p>No adverse finding was retained for this area.</p>
            )}
          </article>
        ))}
      </div>
    </div>
  );
}

function SubdomainsPanel({ result }: { result: ReconResult | null }) {
  const subdomains = result?.publicIntelligence.subdomains ?? [];
  const history = result?.publicIntelligence.subdomainHistory ?? [];
  const certificates = result?.publicIntelligence.certificates ?? [];
  return (
    <>
      <PanelIntro
        meaning="Hostnames found through Certificate Transparency, DNS probing, service records, NSEC data, and live TLS certificates."
        title="The domain’s public hostname map"
        why="Subdomains reveal externally visible products and infrastructure. Discovery confirms public evidence for a name, not ownership of the application behind it."
      />
      <div className="evidence-group">
        <SectionTitle count={subdomains.length} title="Discovered subdomains" />
        {subdomains.length > 0 ? (
          <HostList hosts={subdomains} />
        ) : (
          <EmptyFinding>No public subdomain was retained by this scan.</EmptyFinding>
        )}
      </div>
      <div className="evidence-group">
        <DataDisclosure count={history.length} label="All historically observed names">
          {history.length > 0 ? (
            <div className="finding-list compact-finding-list">
              {history.map((host) => (
                <div className="data-row host-row" key={host.hostname}>
                  <div>
                    <strong>{host.hostname}</strong>
                    <span>
                      First seen {formatDateShort(host.firstSeen)} · Last seen{" "}
                      {formatDateShort(host.lastSeen)}
                    </span>
                  </div>
                  <div>
                    <span
                      className={
                        host.currentlyPresent
                          ? "source-pill"
                          : "source-pill source-pill-warn"
                      }
                    >
                      {host.currentlyPresent ? "observed now" : "historical only"}
                    </span>
                    <small>{host.sources.join(" · ")}</small>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <EmptyFinding>
              The global subdomain history will grow as domains are rechecked.
            </EmptyFinding>
          )}
        </DataDisclosure>
      </div>
      <div className="evidence-group">
        <SectionTitle count={certificates.length} title="TLS certificates" />
        {certificates.length > 0 ? (
          <div className="finding-list">
            {certificates.map((certificate, index) => (
              <article
                className="finding-card"
                key={`${certificate.subject}-${certificate.source}-${index}`}
              >
                <div className="finding-title">
                  <div>
                    <span className="eyebrow">{certificate.source}</span>
                    <h5>{certificate.subject ?? "Certificate subject unavailable"}</h5>
                  </div>
                  {certificate.grade ? (
                    <span className="grade-pill">{certificate.grade}</span>
                  ) : null}
                </div>
                <dl className="detail-grid">
                  <Detail label="Issuer" value={certificate.issuer ?? "Unknown"} />
                  <Detail
                    label="Expires"
                    value={formatTimestamp(certificate.expiresAt)}
                  />
                  <Detail
                    label="Names covered"
                    value={`${certificate.sans.length} SANs`}
                  />
                  <Detail label="Evidence source" value={certificate.source} />
                </dl>
                {certificate.sans.length > 0 ? (
                  <DataDisclosure
                    count={certificate.sans.length}
                    label="Certificate names"
                  >
                    <StringList values={certificate.sans} />
                  </DataDisclosure>
                ) : null}
              </article>
            ))}
          </div>
        ) : (
          <EmptyFinding>No certificate record was retained.</EmptyFinding>
        )}
      </div>
    </>
  );
}

function HostList({ hosts }: { hosts: DiscoveredHost[] }) {
  return (
    <div className="finding-list compact-finding-list">
      {hosts.map((host) => (
        <div className="data-row host-row" key={host.hostname}>
          <div>
            <strong>{host.hostname}</strong>
            <span>
              {host.addresses.length > 0
                ? host.addresses.join(" · ")
                : host.cname ?? "No live address retained"}
            </span>
          </div>
          <div>
            <span className={host.sensitive ? "source-pill source-pill-warn" : "source-pill"}>
              {host.sensitive ? "review" : host.source}
            </span>
            <small>
              {host.firstSeen || host.lastSeen
                ? `${formatDateShort(host.firstSeen)} – ${formatDateShort(host.lastSeen)}`
                : `Found via ${host.source}`}
            </small>
          </div>
        </div>
      ))}
    </div>
  );
}

function EmailDnsPanel({
  domain,
  result,
  spf,
}: {
  domain: DomainInventoryItem;
  result: ReconResult | null;
  spf: SpfResolution | null;
}) {
  if (!result) {
    return (
      <>
        <PanelIntro
          meaning="The published records that control who may send mail and where mail is delivered."
          title="Email authentication and DNS"
          why="Strong SPF, DKIM, and DMARC reduce spoofing. DNS records also reveal the providers configured for the domain."
        />
        {domain.spfRecord ? (
          <div className="finding-card">
            <span className="eyebrow">Published SPF record</span>
            <code className="record-code">{domain.spfRecord}</code>
          </div>
        ) : (
          <EmptyFinding>No completed DNS result is available.</EmptyFinding>
        )}
      </>
    );
  }

  const dmarc = result.mailSecurity.dmarc;
  const activeDkim = result.mailSecurity.dkim.filter((item) => !item.revoked);
  const allQueries = uniqueDnsQueries([
    ...result.records.foundation,
    ...result.records.probedCnames,
    ...result.records.srv,
  ]);
  const rawQueries = allQueries.filter((query) => query.records.length > 0);
  const dnsCoverage = summarizeDnsCoverage(allQueries);
  return (
    <>
      <PanelIntro
        meaning="Mail-routing and authentication controls read directly from public DNS, with the raw records available below."
        title="How this domain sends and protects email"
        why="SPF authorizes senders, DKIM signs messages, and DMARC tells receivers how to handle failed authentication. Missing controls increase spoofing risk."
      />
      <div className="mail-control-grid">
        <MailControl
          label="SPF"
          meaning="Which systems may send mail for this domain."
          status={result.spfPosture.allPolicy.replaceAll("_", " ")}
          value={result.spf.rootRecord ?? domain.spfRecord ?? "Not published"}
        />
        <MailControl
          label="DMARC"
          meaning="What receivers should do when SPF or DKIM authentication fails."
          status={dmarc.policy ?? "missing"}
          value={
            dmarc.record ??
            "No DMARC policy was published at _dmarc for this domain."
          }
        />
        <MailControl
          label="DKIM"
          meaning="Public keys used to verify cryptographic signatures on messages."
          status={`${activeDkim.length} active`}
          value={`${result.mailSecurity.dkim.length} selectors returned a key or revocation signal.`}
        />
        <MailControl
          label="DNSSEC"
          meaning="Whether DNS responses have cryptographic authenticity data."
          status={result.dnssec.status}
          value={`${result.dnssec.dsRecords.length} DS · ${result.dnssec.dnskeyRecords.length} DNSKEY records`}
        />
        <MailControl
          label="MTA-STS"
          meaning="Policy that asks inbound mail servers to require authenticated TLS."
          status={result.mailSecurity.mtaSts ? "published" : "missing"}
          value={result.mailSecurity.mtaSts ?? "Not published"}
        />
        <MailControl
          label="TLS reporting"
          meaning="Destination for reports about problems delivering mail over TLS."
          status={result.mailSecurity.tlsRpt ? "published" : "missing"}
          value={result.mailSecurity.tlsRpt ?? "Not published"}
        />
        <MailControl
          label="BIMI"
          meaning="A brand-indicator policy that can reference a verified logo."
          status={result.mailSecurity.bimi ? "published" : "missing"}
          value={result.mailSecurity.bimi ?? "Not published"}
        />
        <MailControl
          label="DANE for mail"
          meaning="TLSA records can bind mail transport certificates through DNSSEC."
          status={
            result.mailSecurity.tlsa.length > 0
              ? `${result.mailSecurity.tlsa.length} records`
              : "not observed"
          }
          value={
            result.mailSecurity.tlsa.map((record) => record.data).join(" · ") ||
            "No TLSA record was retained for a probed mail service."
          }
        />
      </div>
      <DataDisclosure count={dmarc.enabled ? 1 : 0} label="DMARC policy details">
        {dmarc.enabled ? (
          <dl className="detail-grid">
            <Detail label="Policy" value={dmarc.policy ?? "Not set"} />
            <Detail
              label="Subdomain policy"
              value={dmarc.subdomainPolicy ?? "Inherits apex policy"}
            />
            <Detail label="Applied percentage" value={`${dmarc.pct}%`} />
            <Detail label="DKIM alignment" value={dmarc.adkim} />
            <Detail label="SPF alignment" value={dmarc.aspf} />
            <Detail
              label="Aggregate reports"
              value={dmarc.rua.join(" · ") || "No rua destination"}
            />
            <Detail
              label="Forensic reports"
              value={dmarc.ruf.join(" · ") || "No ruf destination"}
            />
            <Detail
              label="Failure options"
              value={dmarc.fo.join(" · ") || "Receiver default"}
            />
          </dl>
        ) : (
          <EmptyFinding>
            No DMARC policy was retained, so alignment and reporting settings
            are unavailable.
          </EmptyFinding>
        )}
      </DataDisclosure>
      {result.mailSecurity.dkim.length > 0 ? (
        <DataDisclosure
          count={result.mailSecurity.dkim.length}
          label="DKIM selector details"
        >
          <div className="finding-list compact-finding-list">
            {result.mailSecurity.dkim.map((finding) => (
              <div className="data-row" key={finding.query}>
                <div>
                  <strong>{finding.selector}</strong>
                  <span>
                    {finding.provider ?? "Provider not catalogued"} ·{" "}
                    {finding.revoked ? "revoked key" : "active public key"}
                  </span>
                  {finding.notes ? <small>{finding.notes}</small> : null}
                </div>
                <div>
                  <span
                    className={
                      finding.revoked
                        ? "source-pill source-pill-warn"
                        : "source-pill"
                    }
                  >
                    {finding.keyType}
                  </span>
                  <small>
                    {[
                      finding.keyLength
                        ? `${finding.keyLength}-bit key`
                        : "length unavailable",
                      finding.hashAlgorithms.join("/"),
                      finding.serviceType,
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </small>
                </div>
              </div>
            ))}
          </div>
        </DataDisclosure>
      ) : null}
      {spf && spf.records.length > 0 ? (
        <DataDisclosure count={spf.records.length} label="Recursive SPF path">
          <ol className="spf-path">
            {spf.records.map((record) => (
              <li key={`${record.domain}-${record.depth}`}>
                <span>{record.depth}</span>
                <div>
                  <strong>{record.domain}</strong>
                  <code>{record.via}</code>
                </div>
              </li>
            ))}
          </ol>
        </DataDisclosure>
      ) : null}
      <DataDisclosure
        count={spfMechanismCount(result)}
        label="SPF authorization mechanisms"
      >
        <dl className="detail-grid">
          <Detail
            label="IPv4 ranges"
            value={result.spfPosture.ip4.join(" · ") || "None retained"}
          />
          <Detail
            label="IPv6 ranges"
            value={result.spfPosture.ip6.join(" · ") || "None retained"}
          />
          <Detail
            label="A mechanisms"
            value={result.spfPosture.a.join(" · ") || "None retained"}
          />
          <Detail
            label="MX mechanisms"
            value={result.spfPosture.mx.join(" · ") || "None retained"}
          />
          <Detail
            label="Exists mechanisms"
            value={result.spfPosture.exists.join(" · ") || "None retained"}
          />
          <Detail
            label="Redirect"
            value={result.spfPosture.redirect ?? "No redirect"}
          />
          <Detail
            label="PTR mechanism"
            value={result.spfPosture.ptr ? "Published" : "Not published"}
          />
          <Detail
            label="All policy"
            value={result.spfPosture.allPolicy.replaceAll("_", " ")}
          />
        </dl>
      </DataDisclosure>
      <DataDisclosure count={dnsCoverage.length} label="DNS query coverage">
        <DnsCoverageTable rows={dnsCoverage} />
      </DataDisclosure>
      <DataDisclosure count={rawQueries.length} label="Raw DNS records">
        <RawDnsQueries queries={rawQueries} />
      </DataDisclosure>
      <PassiveDnsDisclosure result={result} />
    </>
  );
}

function MailControl({
  label,
  meaning,
  status,
  value,
}: {
  label: string;
  meaning: string;
  status: string;
  value: string;
}) {
  return (
    <article className="mail-control">
      <div>
        <h5>{label}</h5>
        <span className="source-pill">{status}</span>
      </div>
      <p>{meaning}</p>
      <code title={value}>{truncate(value, 150)}</code>
    </article>
  );
}

function RawDnsQueries({ queries }: { queries: DnsQueryResult[] }) {
  if (queries.length === 0) {
    return <EmptyFinding>No populated DNS answer was retained.</EmptyFinding>;
  }
  return (
    <div className="raw-dns-list">
      {queries.map((query) => (
        <div className="raw-dns-group" key={`${query.type}-${query.name}`}>
          <div>
            <strong>{query.type}</strong>
            <span>{query.name}</span>
            <small>
              response {query.responseCode}
              {query.authenticatedData ? " · authenticated data" : ""}
            </small>
          </div>
          <ul>
            {query.records.map((record, index) => (
              <li key={`${record.data}-${index}`}>
                <code>{record.data}</code>
                <span>TTL {record.ttl}s</span>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

function DnsCoverageTable({
  rows,
}: {
  rows: ReturnType<typeof summarizeDnsCoverage>;
}) {
  if (rows.length === 0) {
    return <EmptyFinding>No DNS question coverage was retained.</EmptyFinding>;
  }
  return (
    <div className="coverage-table" role="table" aria-label="DNS query coverage">
      <div className="coverage-table-row coverage-table-heading" role="row">
        <span role="columnheader">Type</span>
        <span role="columnheader">Owners checked</span>
        <span role="columnheader">Owners answered</span>
        <span role="columnheader">Answers</span>
        <span role="columnheader">Authority proof</span>
      </div>
      {rows.map((row) => (
        <div className="coverage-table-row" key={row.type} role="row">
          <strong role="cell">{row.type}</strong>
          <span role="cell">{row.attemptedOwners}</span>
          <span role="cell">{row.answeredOwners}</span>
          <span role="cell">{row.answerRecords}</span>
          <span role="cell">{row.authorityRecords}</span>
        </div>
      ))}
    </div>
  );
}

function PassiveDnsDisclosure({ result }: { result: ReconResult }) {
  const history = result.publicIntelligence.passiveDns ?? [];
  return (
    <DataDisclosure count={history.length} label="DNS observation history">
      {history.length > 0 ? (
        <div className="finding-list compact-finding-list">
          {history.map((record) => (
            <div
              className="data-row"
              key={`${record.hostname}-${record.recordType}-${record.value}`}
            >
              <div>
                <strong>
                  {record.recordType} · {record.hostname}
                </strong>
                <code>{record.value}</code>
                <span>
                  First seen {formatDateShort(record.firstSeen)} · Last seen{" "}
                  {formatDateShort(record.lastSeen)} · TTL {record.ttl}s
                </span>
              </div>
              <div>
                <span
                  className={
                    record.currentlyPresent
                      ? "source-pill"
                      : "source-pill source-pill-warn"
                  }
                >
                  {record.currentlyPresent ? "observed now" : "historical only"}
                </span>
                <small>{record.sources.join(" · ")}</small>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <EmptyFinding>
          DNS history begins accumulating with scans completed after this
          release.
        </EmptyFinding>
      )}
    </DataDisclosure>
  );
}

function WebsitePanel({
  domain,
  result,
}: {
  domain: string;
  result: ReconResult | null;
}) {
  const website = result?.website;
  const web =
    result && result.schemaVersion >= 4 ? result.publicIntelligence.web : null;
  const history =
    result && result.schemaVersion >= 4
      ? result.publicIntelligence.historicalUrls
      : [];
  const scriptHosts =
    result && web
      ? summarizeScriptHosts(web.scriptSources, result.checkedDomain)
      : [];
  const scannedPages = web?.scannedPages ?? [];
  const jsAnalysis = web?.jsAnalysis ?? null;
  const hasPageCoverage = Array.isArray(web?.scannedPages);
  const retrieval = web?.retrieval ?? null;
  const websiteEvidenceUnavailable =
    retrieval?.coverage === "blocked" ||
    retrieval?.coverage === "unavailable";
  return (
    <>
      <PanelIntro
        meaning="Signals observed in the live public webpage plus URLs indexed by public web archives."
        title="The website’s observable behavior"
        why="Redirects, scripts, APIs, headers, cookies, and archived paths help explain how the public product is assembled and how it has changed."
      />
      <UrlInventoryPanel domain={domain} />
      {website ? (
        <div className="website-summary">
          <dl className="detail-grid">
            <Detail label="Scan result" value={website.status} />
            <Detail
              label="Evidence source"
              value={
                website.source === "spider-rendered"
                  ? "Spider rendered fallback"
                  : "Direct HTTPS"
              }
            />
            <Detail
              label="HTTP response"
              value={website.statusCode === null ? "No response" : String(website.statusCode)}
            />
            <Detail
              label="Final URL"
              value={website.finalUrl ?? website.requestedUrl}
            />
            <Detail label="Page title" value={website.pageTitle ?? "Unavailable"} />
            <Detail
              label="Page size read"
              value={`${Math.round(website.bytesRead / 1024)} KB`}
            />
            <Detail
              label="Content type"
              value={website.contentType ?? "Unavailable"}
            />
            <Detail
              label="Embedded resources"
              value={String(website.embeddedResourceCount)}
            />
            <Detail
              label="Inline scripts"
              value={String(website.inlineScriptCount)}
            />
            <Detail
              label="External script sources"
              value={String(website.scriptSourceCount)}
            />
            <Detail
              label="Favicon fingerprint"
              value={
                web?.faviconHash === null || web?.faviconHash === undefined
                  ? "Not retained"
                  : String(web.faviconHash)
              }
            />
            <Detail label="Scanned at" value={formatTimestamp(website.scannedAt)} />
          </dl>
          {website.redirects.length > 0 ? (
            <DataDisclosure
              count={website.redirects.length}
              label="Redirect chain"
            >
              <ol className="plain-list ordered-list">
                {website.redirects.map((redirect) => (
                  <li key={redirect}>
                    <code>{redirect}</code>
                  </li>
                ))}
              </ol>
            </DataDisclosure>
          ) : null}
          {website.error ? <p className="panel-note">{website.error}</p> : null}
        </div>
      ) : (
        <EmptyFinding>No website scan is stored for this domain.</EmptyFinding>
      )}
      {web ? (
        <>
          {retrieval ? (
            <div className="evidence-group">
              <SectionTitle title="Website retrieval coverage" />
              <dl className="detail-grid">
                <Detail
                  label="Coverage"
                  value={
                    retrieval.coverage === "spider-rendered"
                      ? "Recovered with Spider"
                      : retrieval.coverage === "direct"
                        ? "Direct page inspected"
                        : "Website evidence not inspected"
                  }
                />
                <Detail
                  label="Direct response"
                  value={
                    retrieval.directStatusCode === null
                      ? "No response"
                      : `HTTP ${retrieval.directStatusCode}`
                  }
                />
                <Detail
                  label="Direct block"
                  value={retrieval.challengeReason ?? "None detected"}
                />
                <Detail
                  label="Challenge provider"
                  value={retrieval.challengeProvider ?? "Not identified"}
                />
                <Detail
                  label="Spider outcome"
                  value={retrieval.spider.outcome}
                />
                <Detail
                  label="Spider checked"
                  value={formatTimestamp(retrieval.spider.checkedAt)}
                />
                <Detail
                  label="Per-scan cost ceiling"
                  value={`${retrieval.spider.creditCap} credits ($0.01)`}
                />
                <Detail
                  label="Credits reported"
                  value={
                    retrieval.spider.creditsUsed === null
                      ? "Not returned by provider"
                      : String(retrieval.spider.creditsUsed)
                  }
                />
                <Detail
                  label="Rendered network requests"
                  value={String(retrieval.spider.networkRequestCount)}
                />
                <Detail
                  label="Spider cache"
                  value={`${retrieval.spider.cacheMaxAgeHours} hours`}
                />
              </dl>
              <p className="panel-note">
                {retrieval.coverage === "spider-rendered"
                  ? "The direct page was blocked, so SenderStack inspected one Spider-rendered page. Only normalized public evidence is stored; raw traffic, cookies, token values, and payload values are discarded."
                  : retrieval.spider.error ??
                    "Spider was not needed because direct website evidence was available."}
              </p>
            </div>
          ) : null}
          {websiteEvidenceUnavailable ? (
            <p className="panel-note">
              The website could not be inspected reliably. Counts below describe
              only other public sources and must not be read as proof that the
              website has no scripts, APIs, pixels, or technologies.
            </p>
          ) : null}
          <div className="evidence-group">
            <SectionTitle title="Site architecture and markets" />
            <div className="website-signal-grid">
              <article>
                <span>Indexed URLs</span>
                <strong>{web.sitemapUrls.length}</strong>
                <small>URLs declared in public sitemaps</small>
              </article>
              <article>
                <span>Language variants</span>
                <strong>{web.hreflangs.length}</strong>
                <small>Published hreflang targets</small>
              </article>
              <article>
                <span>API surfaces</span>
                <strong>
                  {websiteEvidenceUnavailable
                    ? "Not inspected"
                    : web.apiSurface?.length ?? web.apiEndpoints.length}
                </strong>
                <small>
                  Public client-side endpoints with retained evidence
                </small>
              </article>
              <article>
                <span>Third-party script hosts</span>
                <strong>
                  {websiteEvidenceUnavailable
                    ? "Not inspected"
                    : scriptHosts.filter((host) => !host.firstParty).length}
                </strong>
                <small>External hosts referenced by retained scripts</small>
              </article>
              <article>
                <span>Pages inspected</span>
                <strong>
                  {hasPageCoverage ? scannedPages.length : "Not retained"}
                </strong>
                <small>
                  {hasPageCoverage
                    ? "Homepage plus selected public page templates"
                    : "Recheck to collect explicit page coverage"}
                </small>
              </article>
            </div>
          </div>
          {!hasPageCoverage && !jsAnalysis ? (
            <p className="panel-note">
              This saved scan predates explicit page and JavaScript coverage
              reporting. Recheck the domain to record what was inspected.
            </p>
          ) : null}
          {jsAnalysis ? (
            <div className="evidence-group">
              <SectionTitle title="JavaScript analysis coverage" />
              <dl className="detail-grid">
                <Detail
                  label="Entry scripts found"
                  value={String(jsAnalysis.entryScriptCount)}
                />
                <Detail
                  label="Scripts inspected"
                  value={`${jsAnalysis.fetchedScriptCount} of ${jsAnalysis.attemptedScriptCount} attempted`}
                />
                <Detail
                  label="Imported chunks found"
                  value={String(jsAnalysis.discoveredImportCount)}
                />
                <Detail
                  label="Import depth reached"
                  value={String(jsAnalysis.maxDepthReached)}
                />
                <Detail
                  label="JavaScript read"
                  value={`${Math.round(jsAnalysis.bytesInspected / 1024)} KB`}
                />
                <Detail
                  label="Source maps found"
                  value={String(jsAnalysis.sourceMapCount)}
                />
                <Detail
                  label="Coverage status"
                  value={jsAnalysis.truncated ? "Budget reached" : "Completed"}
                />
                <Detail
                  label="Script safety limit"
                  value={String(jsAnalysis.resourceLimit)}
                />
              </dl>
              <p className="panel-note">
                SenderStack follows public static and dynamic imports without
                executing the code. “Budget reached” means more candidates
                existed than the safe stage limits allowed; it is not a clean
                absence of additional technology.
              </p>
            </div>
          ) : null}
          <div className="data-disclosure-grid">
            {hasPageCoverage ? (
              <DataDisclosure count={scannedPages.length} label="Pages inspected">
                <StringList
                  empty="The page stage completed without retaining a public HTML page."
                  values={scannedPages}
                />
              </DataDisclosure>
            ) : null}
            {jsAnalysis ? (
              <DataDisclosure
                count={jsAnalysis.scannedUrls.length}
                label="JavaScript resources inspected"
              >
                <StringList
                  empty="The JavaScript stage completed without reading a public script resource."
                  values={jsAnalysis.scannedUrls}
                />
              </DataDisclosure>
            ) : null}
            <DataDisclosure
              count={web.apiSurface?.length ?? web.apiEndpoints.length}
              label="Public API surface"
            >
              <ApiSurfaceList
                endpoints={web.apiSurface ?? []}
                legacyUrls={web.apiEndpoints}
              />
            </DataDisclosure>
            {web.networkRequests ? (
              <DataDisclosure
                count={web.networkRequests.length}
                label="Rendered browser network evidence"
              >
                {web.networkRequests.length > 0 ? (
                  <div className="finding-list compact-finding-list">
                    {web.networkRequests.map((request) => (
                      <div
                        className="data-row"
                        key={`${request.method}:${request.urlTemplate}`}
                      >
                        <div>
                          <strong>
                            {request.method} {request.host}
                          </strong>
                          <code>{request.urlTemplate}</code>
                          <span>
                            {[
                              request.resourceType,
                              request.contentType,
                              request.statusCode === null
                                ? null
                                : `HTTP ${request.statusCode}`,
                            ]
                              .filter(Boolean)
                              .join(" · ") || "Response metadata not returned"}
                          </span>
                          {request.queryParameters.length > 0 ||
                          request.requestBodyFields.length > 0 ? (
                            <span>
                              Query fields:{" "}
                              {request.queryParameters.join(", ") || "none"} ·
                              Body fields:{" "}
                              {request.requestBodyFields.join(", ") || "none"}
                            </span>
                          ) : null}
                        </div>
                        <span className="source-pill">
                          {request.firstParty ? "first party" : "third party"}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <EmptyFinding>
                    No browser network events were returned for the rendered
                    page.
                  </EmptyFinding>
                )}
              </DataDisclosure>
            ) : null}
            {web.apiSchemaAnalysis ? (
              <DataDisclosure
                count={web.apiSchemaAnalysis.discoveredDocumentCount}
                label="API documentation coverage"
              >
                <dl className="detail-grid">
                  <Detail
                    label="Documents attempted"
                    value={String(
                      web.apiSchemaAnalysis.attemptedDocumentCount,
                    )}
                  />
                  <Detail
                    label="Schemas parsed"
                    value={String(web.apiSchemaAnalysis.parsedDocumentCount)}
                  />
                  <Detail
                    label="Declared operations"
                    value={String(web.apiSchemaAnalysis.endpointCount)}
                  />
                  <Detail
                    label="Coverage status"
                    value={
                      web.apiSchemaAnalysis.truncated
                        ? "Safety limit reached"
                        : "Completed"
                    }
                  />
                </dl>
                <StringList
                  empty="No public API document URL was retained."
                  values={web.apiSchemaAnalysis.documentUrls}
                />
              </DataDisclosure>
            ) : null}
            <DataDisclosure count={scriptHosts.length} label="Script host summary">
              {scriptHosts.length > 0 ? (
                <div className="finding-list compact-finding-list">
                  {scriptHosts.map((host) => (
                    <div className="data-row" key={host.host}>
                      <div>
                        <strong>{host.host}</strong>
                        <span>
                          {host.references} retained script reference
                          {host.references === 1 ? "" : "s"}
                        </span>
                      </div>
                      <span className="source-pill">
                        {host.firstParty ? "first party" : "third party"}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyFinding>No valid script host was retained.</EmptyFinding>
              )}
            </DataDisclosure>
            <DataDisclosure count={web.scriptSources.length} label="Script sources">
              <StringList values={web.scriptSources} />
            </DataDisclosure>
            <DataDisclosure count={web.cookieNames.length} label="Cookie names">
              <StringList values={web.cookieNames} />
            </DataDisclosure>
            <DataDisclosure
              count={Object.keys(web.headers).length}
              label="Response headers"
            >
              <KeyValueList values={web.headers} />
            </DataDisclosure>
            <DataDisclosure count={web.robotsPaths.length} label="Robots.txt paths">
              <StringList values={web.robotsPaths} />
            </DataDisclosure>
            <DataDisclosure count={web.sitemapUrls.length} label="Sitemap URLs">
              <StringList values={web.sitemapUrls} />
            </DataDisclosure>
            <DataDisclosure count={web.hreflangs.length} label="Language variants">
              <StringList values={web.hreflangs} />
            </DataDisclosure>
            <DataDisclosure
              count={Object.keys(web.metadata).length}
              label="Page metadata"
            >
              <KeyValueList values={web.metadata} />
            </DataDisclosure>
          </div>
        </>
      ) : null}
      <div className="evidence-group">
        <SectionTitle count={history.length} title="Archived public URLs" />
        {history.length > 0 ? (
          <div className="finding-list compact-finding-list">
            {history.map((item) => (
              <div className="data-row history-row" key={item.url}>
                <div>
                  <code>{item.url}</code>
                  <span>
                    First seen {formatDateShort(item.firstSeen)} · Last seen{" "}
                    {formatDateShort(item.lastSeen)}
                  </span>
                </div>
                <div>
                  <span className="source-pill">
                    {item.statusCode ?? "status unknown"}
                  </span>
                  <small>Public web archive</small>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyFinding>No archived URL was returned by the public source.</EmptyFinding>
        )}
      </div>
    </>
  );
}

function InfrastructurePanel({ result }: { result: ReconResult | null }) {
  const intelligence = result?.publicIntelligence;
  return (
    <>
      <PanelIntro
        meaning="Network ownership, registration, certificate, and public package records associated with the scanned domain."
        title="Who operates the public footprint"
        why="These records help distinguish a company-controlled system from shared hosting and identify infrastructure or namespaces associated with the organization."
      />
      {!intelligence ? (
        <EmptyFinding>
          This stored scan predates infrastructure enrichment. Recheck the domain
          to collect it.
        </EmptyFinding>
      ) : (
        <>
          <div className="evidence-group">
            <SectionTitle count={intelligence.asns.length} title="Networks and ASNs" />
            {intelligence.asns.length > 0 ? (
              <div className="finding-list compact-finding-list">
                {intelligence.asns.map((asn) => (
                  <div
                    className="data-row"
                    key={`${asn.asn}-${asn.prefix}-${asn.sourceIp}`}
                  >
                    <div>
                      <strong>{asn.asn}</strong>
                      <span>{asn.orgName}</span>
                    </div>
                    <div>
                      <span className="source-pill">{asn.classification}</span>
                      <small>{asn.prefix} · via {asn.sourceIp}</small>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyFinding>No network ownership record was retained.</EmptyFinding>
            )}
          </div>
          <div className="evidence-group">
            <SectionTitle count={intelligence.whois ? 1 : 0} title="Domain registration" />
            {intelligence.whois ? (
              <div className="website-summary">
                <dl className="detail-grid">
                  <Detail
                    label="Registrar"
                    value={intelligence.whois.registrar ?? "Unknown"}
                  />
                  <Detail
                    label="Organization"
                    value={intelligence.whois.organization ?? "Not public"}
                  />
                  <Detail
                    label="Created"
                    value={formatTimestamp(intelligence.whois.createdAt)}
                  />
                  <Detail
                    label="Updated"
                    value={formatTimestamp(intelligence.whois.updatedAt)}
                  />
                  <Detail
                    label="Expires"
                    value={formatTimestamp(intelligence.whois.expiresAt)}
                  />
                  <Detail
                    label="Name servers"
                    value={
                      intelligence.whois.nameServers.length > 0
                        ? intelligence.whois.nameServers.join(" · ")
                        : "Not returned"
                    }
                  />
                </dl>
              </div>
            ) : (
              <EmptyFinding>No public registration result was available.</EmptyFinding>
            )}
          </div>
          <div className="evidence-group">
            <SectionTitle count={intelligence.packages.length} title="Public packages" />
            {intelligence.packages.length > 0 ? (
              <div className="finding-list compact-finding-list">
                {intelligence.packages.map((item) => (
                  <div className="data-row" key={`${item.ecosystem}-${item.name}`}>
                    <div>
                      <strong>{item.name}</strong>
                      <span>
                        An exact public package namespace was associated with the
                        domain.
                      </span>
                    </div>
                    <div>
                      <span className="source-pill">{item.ecosystem}</span>
                      <a href={item.sourceUrl} rel="noreferrer" target="_blank">
                        View source
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyFinding>No exact public package namespace was found.</EmptyFinding>
            )}
          </div>
        </>
      )}
    </>
  );
}

function ChangesPanel({
  domain,
  result,
}: {
  domain: DomainInventoryItem;
  result: ReconResult | null;
}) {
  const current =
    result && result.schemaVersion >= 4 ? result : null;
  const changes = current?.changes ?? [];
  const warnings = result?.warnings ?? [];
  const warningGroups = groupWarnings(warnings);
  const unknowns = current?.publicIntelligence.unknownFingerprints ?? [];
  const changeHistory = current?.publicIntelligence.changeHistory ?? [];
  return (
    <>
      <PanelIntro
        meaning="When the domain was added and checked, what changed since the prior completed scan, what sources completed, and what limits interpretation."
        title="Provenance and scan quality"
        why="A finding is only useful with its date and evidence context. Warnings explain gaps; unknown fingerprints show where SenderStack can learn without inventing a provider."
      />
      <dl className="detail-grid scan-date-grid">
        <Detail label="Added to inventory" value={formatTimestamp(domain.addedAt)} />
        <Detail
          label="Last checked by us"
          value={formatTimestamp(domain.lastCheckedAt)}
        />
        <Detail
          label="Last successful check"
          value={formatTimestamp(domain.lastSuccessAt)}
        />
        <Detail
          label="Public DNS questions"
          value={String(domain.lookupCount)}
        />
        {result ? (
          <>
            <Detail label="Result captured" value={formatTimestamp(result.checkedAt)} />
            <Detail label="Schema version" value={String(result.schemaVersion)} />
          </>
        ) : null}
      </dl>
      {result && result.schemaVersion < 6 ? (
        <div className="report-generation-note">
          <strong>Older reporting generation</strong>
          <span>
            This result can be read, but its changes do not distinguish source
            outages from confirmed removals. Recheck for the current trust
            model.
          </span>
        </div>
      ) : null}
      <div className="context-grid">
        <ChangeList changes={changes} />
        <WarningGroups groups={warningGroups} />
      </div>
      {changeHistory.length > 0 ? (
        <DataDisclosure
          count={changeHistory.length}
          label="Complete saved change timeline"
        >
          <div className="finding-list compact-finding-list">
            {changeHistory.map((change, index) => (
              <div
                className="data-row"
                key={`${change.currentCheckId}-${change.changeType}-${index}`}
              >
                <div>
                  <strong>{change.description}</strong>
                  <span>{formatTimestamp(change.detectedAt)}</span>
                </div>
                <span className="source-pill">{change.changeType}</span>
              </div>
            ))}
          </div>
        </DataDisclosure>
      ) : null}
      {current ? (
        <>
          <div className="evidence-group">
            <SectionTitle title="Coverage" />
            <div className="coverage-grid">
              <GlanceCard
                label="Stages"
                note="completed / requested"
                value={`${current.coverage.completedStages.length}/${current.coverage.requestedStages}`}
              />
              <GlanceCard
                label="Subdomains probed"
                note="live DNS follow-up"
                value={current.coverage.subdomainsProbed}
              />
              <GlanceCard
                label="Paths probed"
                note="curated public paths"
                value={current.coverage.pathsProbed}
              />
              <GlanceCard
                label="Public sources"
                note="core sources queried"
                value={current.coverage.publicSourcesQueried}
              />
            </div>
            <DataDisclosure
              count={current.coverage.completedStages.length}
              label="Completed stages"
            >
              <div className="token-grid">
                {current.coverage.completedStages.map((stage) => (
                  <code key={stage}>{stage}</code>
                ))}
              </div>
            </DataDisclosure>
          </div>
          <div className="evidence-group">
            <SectionTitle title="Evidence-based interpretation" />
            <div className="interpretation-grid">
              <article className="finding-card">
                <span className="eyebrow">Technical maturity</span>
                <h5>{current.maturityAssessment.overallMaturity}</h5>
                <dl className="mini-fact-list">
                  <Detail
                    label="DNS"
                    value={current.maturityAssessment.dnsMaturity}
                  />
                  <Detail
                    label="Hosting"
                    value={current.maturityAssessment.hostingMaturity}
                  />
                  <Detail
                    label="Email"
                    value={current.maturityAssessment.emailMaturity}
                  />
                  <Detail
                    label="Security"
                    value={current.maturityAssessment.securityMaturity}
                  />
                  <Detail
                    label="DevOps"
                    value={current.maturityAssessment.devopsMaturity}
                  />
                </dl>
                <p>
                  {current.maturityAssessment.signals.join(" ") ||
                    "No maturity signal."}
                </p>
                <small>
                  Directional assessment from the public technical footprint, not
                  a verified statement from the company.
                </small>
              </article>
              <article className="finding-card">
                <span className="eyebrow">Business profile</span>
                <h5>{current.businessProfile.companyStage}</h5>
                <p>
                  {[
                    ...current.businessProfile.businessModel,
                    current.businessProfile.customerType,
                  ]
                    .filter(Boolean)
                    .join(" · ") || "No business profile signal."}
                </p>
                <dl className="mini-fact-list">
                  <Detail
                    label="Technical footprint"
                    value={current.businessProfile.techSophistication}
                  />
                  <Detail
                    label="Hiring signal"
                    value={current.businessProfile.hiringStatus}
                  />
                  <Detail
                    label="Target variants"
                    value={String(current.businessProfile.targetMarkets.length)}
                  />
                  <Detail
                    label="Key vendors"
                    value={String(current.businessProfile.keyVendors.length)}
                  />
                </dl>
                {current.businessProfile.keyVendors.length > 0 ? (
                  <p>{current.businessProfile.keyVendors.join(" · ")}</p>
                ) : null}
                <small>
                  Indicative synthesis of co-occurring public evidence. “Not
                  detected” means the scanner found no supporting signal; it is
                  not proof that the company lacks the capability.
                </small>
              </article>
            </div>
          </div>
          <div className="evidence-group">
            <SectionTitle
              count={unknowns.length}
              title="Uncatalogued learning signals"
            />
            {unknowns.length > 0 ? (
              <div className="finding-list compact-finding-list">
                {unknowns.map((item, index) => (
                  <div
                    className="data-row"
                    key={`${item.fingerprintType}-${item.value}-${index}`}
                  >
                    <div>
                      <strong>{item.value}</strong>
                      <span>{item.sample}</span>
                    </div>
                    <div>
                      <span className="source-pill">{item.fingerprintType}</span>
                      <small>Unverified; no provider is claimed yet</small>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyFinding>No uncatalogued fingerprint was retained.</EmptyFinding>
            )}
          </div>
        </>
      ) : null}
    </>
  );
}

function ChangeList({ changes }: { changes: ReconResult["changes"] }) {
  return (
    <div className="context-card context-card-change">
      <h5>Changes since the last comparable scan</h5>
      {changes.length > 0 ? (
        <div className="change-list">
          {changes.map((change, index) => (
            <article
              key={`${change.entityId ?? change.description}-${index}`}
            >
              <div>
                <span className="source-pill">{change.changeType}</span>
                <span
                  className={
                    change.state === "comparison_withheld"
                      ? "source-pill source-pill-warn"
                      : "source-pill"
                  }
                >
                  {change.state?.replaceAll("_", " ") ?? "changed"}
                </span>
                {change.confidence ? (
                  <span className="source-pill">{change.confidence}</span>
                ) : null}
              </div>
              <p>{change.description}</p>
              {change.before !== undefined || change.after !== undefined ? (
                <small>
                  Before: {change.before || "not observed"} · After:{" "}
                  {change.after || "not observed"}
                </small>
              ) : null}
            </article>
          ))}
        </div>
      ) : (
        <p>No difference from the previous comparable scan was recorded.</p>
      )}
    </div>
  );
}

function WarningGroups({
  groups,
}: {
  groups: ReturnType<typeof groupWarnings>;
}) {
  return (
    <div className="context-card context-card-warning">
      <h5>Scan notes, grouped by impact</h5>
      {groups.length > 0 ? (
        <div className="warning-group-list">
          {groups.map((group) => (
            <details key={group.category}>
              <summary>
                <span>{group.label}</span>
                <strong>{group.items.length}</strong>
              </summary>
              <p>{group.impact}</p>
              <ul>
                {group.items.map((item) => (
                  <li key={item.message}>{item.message}</li>
                ))}
              </ul>
            </details>
          ))}
        </div>
      ) : (
        <p>No scan caveat was recorded.</p>
      )}
    </div>
  );
}

function ToolList({
  empty,
  tools,
}: {
  empty: string;
  tools: InventoryTool[];
}) {
  if (tools.length === 0) return <EmptyFinding>{empty}</EmptyFinding>;
  return (
    <div className="finding-list">
      {tools.map((tool) => (
        <article className="finding-card tool-finding" key={tool.id}>
          <div className="finding-title">
            <span className="tool-monogram" aria-hidden="true">
              {monogram(tool.name)}
            </span>
            <div>
              <span className="eyebrow">
                {tool.category}
                {tool.severity ? ` · ${tool.severity}` : ""}
              </span>
              <h5>{tool.name}</h5>
            </div>
            {tool.homepage ? (
              <a href={tool.homepage} rel="noreferrer" target="_blank">
                Provider site ↗
              </a>
            ) : null}
          </div>
          <p>{tool.description}</p>
          <div className="finding-dates">
            <DateFact label="First seen" value={tool.firstSeenAt} />
            <DateFact label="Last seen" value={tool.lastSeenAt} />
          </div>
          <DataDisclosure count={tool.evidence.length} label="Why we identified it">
            {tool.evidence.length > 0 ? (
              <div className="evidence-proof-list">
                {tool.evidence.map((evidence, index) => {
                  const normalized = normalizeEvidence(evidence);
                  return (
                    <div
                      className="evidence-proof"
                      key={`${normalized.signal}-${normalized.value}-${index}`}
                    >
                      <div>
                        <span className="source-pill">{normalized.signal}</span>
                        <span className="source-pill">
                          {normalized.recordType}
                        </span>
                        <span className="source-pill">
                          {normalized.confidence}
                        </span>
                      </div>
                      <code>{normalized.value}</code>
                      <p>{normalized.meaning}</p>
                      {Object.keys(normalized.details).length > 0 ? (
                        <dl className="key-value-list">
                          {Object.entries(normalized.details).map(
                            ([label, value]) => (
                              <div key={label}>
                                <dt>{label}</dt>
                                <dd>{value}</dd>
                              </div>
                            ),
                          )}
                        </dl>
                      ) : null}
                      {normalized.match &&
                      normalized.match !== normalized.value ? (
                        <small>Matched rule: {normalized.match}</small>
                      ) : null}
                      {normalized.query ? (
                        <small>Observed at: {normalized.query}</small>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            ) : (
              <EmptyFinding>
                The evidence was retained by an older scan format without an
                itemized signal.
              </EmptyFinding>
            )}
          </DataDisclosure>
        </article>
      ))}
    </div>
  );
}

function ApiSurfaceList({
  endpoints,
  legacyUrls,
}: {
  endpoints: ApiEndpointEvidence[];
  legacyUrls: string[];
}) {
  const [activeEndpoint, setActiveEndpoint] = useState<string | null>(null);
  if (endpoints.length === 0) {
    return (
      <>
        <StringList
          empty="No public client-side API endpoint was retained."
          values={legacyUrls}
        />
        {legacyUrls.length > 0 ? (
          <p className="panel-note">
            This saved scan predates structured API evidence. Recheck the
            domain to collect methods, payload shapes, source locations, and
            redacted schema details.
          </p>
        ) : null}
      </>
    );
  }

  return (
    <div className="api-surface-list">
      <p className="panel-note">
        This inventory contains public client-side evidence only. Request
        values, credentials, cookies, and examples are never retained.
      </p>
      {endpoints.map((endpoint, index) => {
        const key =
          `${endpoint.method ?? "UNKNOWN"}:${endpoint.protocol}:` +
          `${endpoint.urlTemplate}:${index}`;
        const expanded = activeEndpoint === key;
        return (
          <article className="api-endpoint-card" key={key}>
            <button
              aria-expanded={expanded}
              className="api-endpoint-trigger"
              onClick={() => setActiveEndpoint(expanded ? null : key)}
              type="button"
            >
              <span className="api-endpoint-identity">
                <span className="api-method">
                  {endpoint.method ?? endpoint.protocol.toUpperCase()}
                </span>
                <code>{endpoint.urlTemplate}</code>
              </span>
              <span className="api-endpoint-pills">
                <span className="source-pill">
                  {endpoint.firstParty ? "first party" : "third party"}
                </span>
                <span className="source-pill">{endpoint.confidence}</span>
                <span aria-hidden="true" className="api-endpoint-toggle">
                  {expanded ? "−" : "+"}
                </span>
              </span>
            </button>
            {expanded ? (
              <div className="api-endpoint-details">
                <dl className="detail-grid">
                  <Detail label="Protocol" value={endpoint.protocol} />
                  <Detail
                    label="Host"
                    value={endpoint.host ?? "Relative or unavailable"}
                  />
                  <Detail
                    label="First seen"
                    value={formatTimestamp(endpoint.firstSeenAt)}
                  />
                  <Detail
                    label="Last checked"
                    value={formatTimestamp(endpoint.lastSeenAt)}
                  />
                </dl>
                <ApiShape
                  contentTypes={endpoint.request.contentTypes}
                  empty="No static request payload shape was exposed."
                  fields={endpoint.request.fields}
                  headerNames={endpoint.request.headerNames}
                  label="Request shape"
                  statusCodes={[]}
                />
                <ApiShape
                  contentTypes={endpoint.response.contentTypes}
                  empty="No public response schema was exposed."
                  fields={endpoint.response.fields}
                  headerNames={[]}
                  label="Response shape"
                  statusCodes={endpoint.response.statusCodes}
                />
                {endpoint.authHints.length > 0 ? (
                  <div className="api-shape">
                    <strong>Authentication hints</strong>
                    <StringList values={endpoint.authHints} />
                  </div>
                ) : null}
                <div className="api-shape">
                  <strong>Evidence</strong>
                  <ul className="plain-list">
                    {endpoint.sources.map((source) => (
                      <li
                        key={
                          `${source.sourceType}:${source.sourceUrl}:` +
                          `${source.lineNumber ?? "none"}:${source.detail}`
                        }
                      >
                        <span className="source-pill">
                          {source.sourceType}
                        </span>{" "}
                        {source.detail}
                        <small>
                          <code>{source.sourceUrl}</code>
                          {source.lineNumber
                            ? ` · line ${source.lineNumber}`
                            : ""}
                        </small>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : null}
          </article>
        );
      })}
    </div>
  );
}

function ApiShape({
  contentTypes,
  empty,
  fields,
  headerNames,
  label,
  statusCodes,
}: {
  contentTypes: string[];
  empty: string;
  fields: ApiEndpointEvidence["request"]["fields"];
  headerNames: string[];
  label: string;
  statusCodes: string[];
}) {
  const values = [
    ...contentTypes.map((value) => `content-type · ${value}`),
    ...headerNames.map((value) => `header · ${value}`),
    ...statusCodes.map((value) => `status · ${value}`),
    ...fields.map(
      (field) =>
        `${field.location} · ${field.name} · ${field.type}` +
        (field.required === true ? " · required" : ""),
    ),
  ];
  return (
    <div className="api-shape">
      <strong>{label}</strong>
      {values.length > 0 ? (
        <ul className="api-field-list">
          {values.map((value) => (
            <li key={value}>
              <code>{value}</code>
            </li>
          ))}
        </ul>
      ) : (
        <p>{empty}</p>
      )}
    </div>
  );
}

function DataDisclosure({
  children,
  count,
  label,
}: {
  children: React.ReactNode;
  count: number;
  label: string;
}) {
  return (
    <details className="data-disclosure">
      <summary>
        <span>{label}</span>
        <span>
          {count}
          <span aria-hidden="true">+</span>
        </span>
      </summary>
      <div>{children}</div>
    </details>
  );
}

function SectionTitle({
  count,
  title,
}: {
  count?: number;
  title: string;
}) {
  return (
    <div className="subsection-title">
      <h5>{title}</h5>
      {typeof count === "number" ? <span>{count}</span> : null}
    </div>
  );
}

function DateFact({ label, value }: { label: string; value: string | null }) {
  return (
    <span title={value ?? undefined}>
      {label} <strong>{formatDateShort(value)}</strong>
    </span>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd title={value}>{value}</dd>
    </div>
  );
}

function StatusPill({ status }: { status: number }) {
  const tone =
    status >= 200 && status < 300
      ? "success"
      : status === 401 || status === 403
        ? "protected"
        : status >= 500
          ? "error"
          : "neutral";
  return <span className={`http-pill http-pill-${tone}`}>HTTP {status}</span>;
}

function StringList({
  empty = "No values were retained.",
  values,
}: {
  empty?: string;
  values: string[];
}) {
  if (values.length === 0) return <EmptyFinding>{empty}</EmptyFinding>;
  return (
    <ul className="plain-list">
      {values.map((value) => (
        <li key={value}>
          <code>{value}</code>
        </li>
      ))}
    </ul>
  );
}

function KeyValueList({ values }: { values: Record<string, string> }) {
  const entries = Object.entries(values);
  if (entries.length === 0) {
    return <EmptyFinding>No values were retained.</EmptyFinding>;
  }
  return (
    <dl className="key-value-list">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function EmptyFinding({ children }: { children: React.ReactNode }) {
  return <p className="empty-finding">{children}</p>;
}

function isTrackingTool(tool: InventoryTool): boolean {
  if (TRACKING_CATEGORIES.has(tool.category)) return true;
  return tool.evidence.some(
    (evidence) =>
      "signal" in evidence &&
      TRACKING_SIGNALS.has(evidence.signal) &&
      /pixel|analytics|tracking|tag manager|gtm-|ga4|segment|amplitude|mixpanel/i.test(
        `${tool.name} ${evidence.value}`,
      ),
  );
}

function historySourceLabel(source: string): string {
  if (source === "customer-scan") return "Saved domain scan";
  if (source === "current-scan") return "Current domain scan";
  return source.replaceAll("-", " ");
}

function normalizeEvidence(
  evidence: SpfEvidence | TechnologyEvidence,
): {
  confidence: string;
  details: Record<string, string>;
  match: string;
  meaning: string;
  query: string;
  recordType: string;
  signal: string;
  value: string;
} {
  if ("signal" in evidence) {
    return {
      confidence: evidence.confidence,
      details: evidence.details ?? {},
      match: evidence.match,
      meaning: evidence.meaning,
      query: evidence.query,
      recordType: evidence.recordType,
      signal: evidence.signal.replaceAll("-", " "),
      value: evidence.value,
    };
  }
  return {
    confidence: "confirmed",
    details: {},
    match: evidence.targetDomain,
    meaning:
      "This provider appears in the recursively resolved SPF authorization path.",
    query: evidence.sourceDomain,
    recordType: "TXT",
    signal: evidence.mechanism,
    value: evidence.targetDomain,
  };
}

function pathMeaning(status: number): string {
  if (status >= 200 && status < 300) {
    return "The server returned distinct public content at this path.";
  }
  if (status === 401) {
    return "The request triggered an authentication response. This is a lead, not proof that the resource exists.";
  }
  if (status === 403) {
    return "The request triggered an access-control or WAF response. This is a blocked probe signal, not confirmed exposure.";
  }
  if (status >= 300 && status < 400) {
    return "The path redirected to another location.";
  }
  if (status === 404) return "The path was not found.";
  if (status >= 500) return "The server returned an error for this path.";
  return "The public server returned this HTTP response.";
}

function uniqueDnsQueries(queries: DnsQueryResult[]): DnsQueryResult[] {
  const seen = new Set<string>();
  return queries.filter((query) => {
    const key = `${query.type}:${query.name}:${query.responseCode}:${query.records
      .map((record) => `${record.type}:${record.data}`)
      .join("|")}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function spfMechanismCount(result: ReconResult): number {
  return (
    result.spfPosture.a.length +
    result.spfPosture.exists.length +
    result.spfPosture.ip4.length +
    result.spfPosture.ip6.length +
    result.spfPosture.mx.length +
    Number(result.spfPosture.ptr) +
    Number(Boolean(result.spfPosture.redirect)) +
    Number(result.spfPosture.allPolicy !== "missing")
  );
}

function gradeTone(grade: Grade): "bad" | "good" | "neutral" | "warn" {
  if (grade === "A") return "good";
  if (grade === "B") return "neutral";
  if (grade === "C") return "warn";
  return "bad";
}

function formatDateShort(value: string | null | undefined): string {
  if (!value) return "unknown";
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return value;
  return new Intl.DateTimeFormat("en", {
    day: "numeric",
    month: "short",
    year: "numeric",
  }).format(date);
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "Not available";
  const date = new Date(value);
  if (Number.isNaN(date.valueOf())) return value;
  return new Intl.DateTimeFormat("en", {
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    month: "short",
    timeZoneName: "short",
    year: "numeric",
  }).format(date);
}

function truncate(value: string, length: number): string {
  return value.length > length ? `${value.slice(0, length - 1)}…` : value;
}

function monogram(name: string): string {
  return name
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0])
    .join("")
    .toUpperCase();
}

function safeFileName(value: string): string {
  return value.replace(/[^a-z0-9.-]+/gi, "-").replace(/^-+|-+$/g, "");
}

function dateSlug(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function downloadFile(name: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}
