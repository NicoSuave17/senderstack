import { ensureSchema, getD1 } from "@/db";
import type {
  DetectedTechnology,
  DnsQueryResult,
  DomainChangeHistoryRecord,
  PassiveDnsHistoryRecord,
  ReconStageResult,
  RelatedDomainCorrelation,
  SubdomainHistoryRecord,
  TechnologyEvidence,
  TechnologyHistoryRecord,
} from "@/lib/recon/types";

const MAX_HISTORY_ROWS = 2_000;
const MAX_CORRELATION_IDS = 100;

type PassiveDnsRow = {
  first_seen: number;
  hostname: string;
  last_seen: number;
  record_type: PassiveDnsHistoryRecord["recordType"];
  source: string;
  ttl: number;
  value: string;
};

type SubdomainRow = {
  first_seen: number;
  last_seen: number;
  root_domain: string;
  source: string;
  subdomain: string;
};

type AnalyticsRow = {
  analytics_id: string;
  domain: string;
  first_seen: number;
  last_seen: number;
  type: string;
};

type TechnologyRow = {
  active: number;
  evidence_json: string;
  first_seen: number;
  last_seen: number;
  source: string;
  technology_id: string;
  technology_name: string;
};

type DomainChangeRow = {
  change_type: DomainChangeHistoryRecord["changeType"];
  current_check_id: string;
  description: string;
  detected_at: number;
  previous_check_id: string | null;
};

type PassiveDnsInsert = {
  firstSeen: number;
  hostname: string;
  id: string;
  lastSeen: number;
  recordType: string;
  rootDomain: string;
  source: string;
  ttl: number;
  value: string;
};

type SubdomainInsert = {
  firstSeen: number;
  id: string;
  lastSeen: number;
  rootDomain: string;
  source: string;
  subdomain: string;
};

export async function stageHistoryStatements(
  d1: D1Database,
  stageResult: ReconStageResult,
  observedAt: number,
): Promise<D1PreparedStatement[]> {
  const queries = passiveQueriesForStage(stageResult);
  const passiveRows = await Promise.all(
    dedupe(
      queries.flatMap((query) =>
        query.records.map((record) => ({
          hostname: normalizeHostname(query.name),
          recordType: record.type,
          source: stageResult.stage,
          ttl: Math.max(0, Math.round(record.ttl)),
          value: record.data.trim(),
        })),
      ),
      (row) =>
        `${row.hostname}\u0000${row.recordType}\u0000${row.value}\u0000${row.source}`,
    )
      .filter((row) => row.hostname && row.value)
      .map(async (row) => ({
        ...row,
        firstSeen: observedAt,
        id: await stableId(
          `dns:${row.hostname}:${row.recordType}:${row.value}:${row.source}`,
        ),
        lastSeen: observedAt,
        rootDomain: stageResult.domain,
      })),
  );

  const subdomainCandidates = [
    ...(stageResult.intelligence?.subdomains ?? []).map((host) => ({
      source: host.source,
      subdomain: host.hostname,
    })),
    ...subdomainQueriesForStage(stageResult)
      .filter((query) => query.records.length > 0)
      .map((query) => ({
        source: stageResult.stage,
        subdomain: query.name,
      })),
  ]
    .map((row) => ({
      source: row.source,
      subdomain: normalizeHostname(row.subdomain),
    }))
    .filter(
      (row) =>
        row.subdomain !== stageResult.domain &&
        row.subdomain.endsWith(`.${stageResult.domain}`),
    );
  const subdomainRows = await Promise.all(
    dedupe(
      subdomainCandidates,
      (row) => `${row.subdomain}\u0000${stageResult.domain}\u0000${row.source}`,
    ).map(async (row) => ({
      firstSeen: observedAt,
      id: await stableId(
        `subdomain:${row.subdomain}:${stageResult.domain}:${row.source}`,
      ),
      lastSeen: observedAt,
      rootDomain: stageResult.domain,
      source: row.source,
      subdomain: row.subdomain,
    })),
  );

  const statements: D1PreparedStatement[] = [];
  if (passiveRows.length > 0) {
    statements.push(passiveDnsUpsert(d1, passiveRows));
  }
  if (subdomainRows.length > 0) {
    statements.push(subdomainUpsert(d1, subdomainRows));
  }
  return statements;
}

export async function completedResultHistoryStatements(
  d1: D1Database,
  domain: string,
  technologies: DetectedTechnology[],
  analyticsIds: string[],
  observedAt: number,
): Promise<D1PreparedStatement[]> {
  const normalizedAnalytics = dedupe(
    analyticsIds
      .map((value) => value.trim().toUpperCase())
      .filter(Boolean)
      .slice(0, MAX_CORRELATION_IDS),
    (value) => value,
  );
  const analyticsRows = await Promise.all(
    normalizedAnalytics.map(async (analyticsId) => ({
      analyticsId,
      domain,
      firstSeen: observedAt,
      id: await stableId(`analytics:${analyticsId}:${domain}`),
      lastSeen: observedAt,
      type: analyticsType(analyticsId),
    })),
  );
  const technologyRows = await Promise.all(
    technologies.map(async (technology) => ({
      active: 1,
      domain,
      evidence: technology.evidence,
      firstSeen: observedAt,
      id: await stableId(`technology:${technology.id}:${domain}`),
      lastSeen: observedAt,
      source: "customer-scan",
      technologyId: technology.id,
      technologyName: technology.name,
    })),
  );

  const statements: D1PreparedStatement[] = [
    d1
      .prepare("UPDATE tech_detections SET active = 0 WHERE domain = ?1")
      .bind(domain),
  ];
  if (analyticsRows.length > 0) {
    statements.push(
      d1.prepare(`
        INSERT INTO analytics_ids (
          id, analytics_id, type, domain, first_seen, last_seen
        )
        SELECT
          json_extract(value, '$.id'),
          json_extract(value, '$.analyticsId'),
          json_extract(value, '$.type'),
          json_extract(value, '$.domain'),
          json_extract(value, '$.firstSeen'),
          json_extract(value, '$.lastSeen')
        FROM json_each(?1)
        WHERE true
        ON CONFLICT(analytics_id, domain) DO UPDATE SET
          type = excluded.type,
          last_seen = excluded.last_seen
      `).bind(JSON.stringify(analyticsRows)),
    );
  }
  if (technologyRows.length > 0) {
    statements.push(
      d1.prepare(`
        INSERT INTO tech_detections (
          id, technology_id, technology_name, domain, evidence_json,
          first_seen, last_seen, active, source
        )
        SELECT
          json_extract(value, '$.id'),
          json_extract(value, '$.technologyId'),
          json_extract(value, '$.technologyName'),
          json_extract(value, '$.domain'),
          json(json_extract(value, '$.evidence')),
          json_extract(value, '$.firstSeen'),
          json_extract(value, '$.lastSeen'),
          json_extract(value, '$.active'),
          json_extract(value, '$.source')
        FROM json_each(?1)
        WHERE true
        ON CONFLICT(technology_id, domain) DO UPDATE SET
          technology_name = excluded.technology_name,
          evidence_json = excluded.evidence_json,
          last_seen = excluded.last_seen,
          active = 1,
          source = excluded.source
      `).bind(JSON.stringify(technologyRows)),
    );
  }
  return statements;
}

export async function lookupPassiveDns(
  hostname: string,
): Promise<PassiveDnsHistoryRecord[]> {
  await ensureSchema();
  const normalized = normalizeHostname(hostname);
  const rows = await getD1()
    .prepare(
      `
        SELECT hostname, record_type, value, ttl, first_seen, last_seen, source
        FROM passive_dns
        WHERE hostname = ?1
        ORDER BY last_seen DESC
        LIMIT ?2
      `,
    )
    .bind(normalized, MAX_HISTORY_ROWS)
    .all<PassiveDnsRow>();
  return mergePassiveDnsRows(rows.results, null);
}

export async function passiveDnsForDomain(
  domain: string,
): Promise<PassiveDnsHistoryRecord[]> {
  await ensureSchema();
  const normalized = normalizeHostname(domain);
  const rows = await getD1()
    .prepare(
      `
        SELECT hostname, record_type, value, ttl, first_seen, last_seen, source
        FROM passive_dns
        WHERE hostname = ?1 OR hostname LIKE ?2
        ORDER BY last_seen DESC
        LIMIT ?3
      `,
    )
    .bind(normalized, `%.${normalized}`, MAX_HISTORY_ROWS)
    .all<PassiveDnsRow>();
  return mergePassiveDnsRows(rows.results, null);
}

export async function subdomainsForDomain(
  domain: string,
): Promise<SubdomainHistoryRecord[]> {
  await ensureSchema();
  const normalized = normalizeHostname(domain);
  const rows = await getD1()
    .prepare(
      `
        SELECT subdomain, root_domain, source, first_seen, last_seen
        FROM subdomain_index
        WHERE root_domain = ?1
        ORDER BY last_seen DESC
        LIMIT ?2
      `,
    )
    .bind(normalized, MAX_HISTORY_ROWS)
    .all<SubdomainRow>();
  return mergeSubdomainRows(rows.results, null);
}

export async function domainsForAnalyticsId(
  analyticsId: string,
): Promise<RelatedDomainCorrelation[]> {
  await ensureSchema();
  const normalized = analyticsId.trim().toUpperCase();
  const rows = await getD1()
    .prepare(
      `
        SELECT analytics_id, type, domain, first_seen, last_seen
        FROM analytics_ids
        WHERE analytics_id = ?1
        ORDER BY last_seen DESC
        LIMIT ?2
      `,
    )
    .bind(normalized, MAX_HISTORY_ROWS)
    .all<AnalyticsRow>();
  return rows.results.map(analyticsCorrelation);
}

export async function domainsUsingTechnology(
  technologyId: string,
): Promise<
  Array<{
    active: boolean;
    domain: string;
    firstSeen: string;
    lastSeen: string;
    technologyId: string;
    technologyName: string;
  }>
> {
  await ensureSchema();
  const rows = await getD1()
    .prepare(
      `
        SELECT
          technology_id, technology_name, domain, first_seen, last_seen, active
        FROM tech_detections
        WHERE technology_id = ?1
        ORDER BY active DESC, last_seen DESC
        LIMIT ?2
      `,
    )
    .bind(technologyId, MAX_HISTORY_ROWS)
    .all<
      Pick<
        TechnologyRow,
        | "active"
        | "first_seen"
        | "last_seen"
        | "technology_id"
        | "technology_name"
      > & { domain: string }
    >();
  return rows.results.map((row) => ({
    active: Boolean(row.active),
    domain: row.domain,
    firstSeen: toIso(row.first_seen),
    lastSeen: toIso(row.last_seen),
    technologyId: row.technology_id,
    technologyName: row.technology_name,
  }));
}

export async function technologyHistory(
  domain: string,
): Promise<TechnologyHistoryRecord[]> {
  await ensureSchema();
  const rows = await getD1()
    .prepare(
      `
        SELECT
          technology_id, technology_name, evidence_json, first_seen,
          last_seen, active, source
        FROM tech_detections
        WHERE domain = ?1
        ORDER BY active DESC, last_seen DESC
        LIMIT ?2
      `,
    )
    .bind(normalizeHostname(domain), MAX_HISTORY_ROWS)
    .all<TechnologyRow>();
  return rows.results.map((row) => ({
    active: Boolean(row.active),
    evidence: parseJson<TechnologyEvidence[]>(row.evidence_json, []),
    firstSeen: toIso(row.first_seen),
    lastSeen: toIso(row.last_seen),
    source: row.source,
    technologyId: row.technology_id,
    technologyName: row.technology_name,
  }));
}

export async function domainChangeHistory(
  domain: string,
): Promise<DomainChangeHistoryRecord[]> {
  await ensureSchema();
  const rows = await getD1()
    .prepare(
      `
        SELECT
          dc.change_type, dc.description, dc.detected_at,
          dc.previous_check_id, dc.current_check_id
        FROM domain_changes dc
        INNER JOIN domains d ON d.id = dc.domain_id
        WHERE d.name = ?1
        ORDER BY dc.detected_at DESC
        LIMIT ?2
      `,
    )
    .bind(normalizeHostname(domain), MAX_HISTORY_ROWS)
    .all<DomainChangeRow>();
  return rows.results.map((row) => ({
    changeType: row.change_type,
    currentCheckId: row.current_check_id,
    description: row.description,
    detectedAt: toIso(row.detected_at),
    previousCheckId: row.previous_check_id,
  }));
}

export async function historySnapshot(
  domain: string,
  stages: ReconStageResult[],
): Promise<{
  changeHistory: DomainChangeHistoryRecord[];
  passiveDns: PassiveDnsHistoryRecord[];
  relatedDomains: RelatedDomainCorrelation[];
  subdomainHistory: SubdomainHistoryRecord[];
  technologyHistory: TechnologyHistoryRecord[];
}> {
  const currentQueries = stages.flatMap((stage) => passiveQueriesForStage(stage));
  const currentDnsKeys = new Set(
    currentQueries.flatMap((query) =>
      query.records.map(
        (record) =>
          `${normalizeHostname(query.name)}\u0000${record.type}\u0000${record.data.trim()}`,
      ),
    ),
  );
  const currentSubdomains = new Set(
    stages.flatMap((stage) => [
      ...(stage.intelligence?.subdomains ?? []).map((host) => host.hostname),
      ...subdomainQueriesForStage(stage)
        .filter((query) => query.records.length > 0)
        .map((query) => query.name),
    ]),
  );
  const analyticsIds = dedupe(
    stages.flatMap((stage) => stage.intelligence?.web?.analyticsIds ?? []),
    (value) => value,
  ).slice(0, MAX_CORRELATION_IDS);
  const currentTechnologies = dedupe(
    stages.flatMap((stage) => stage.technologies),
    (technology) => technology.id,
  );

  const [changeHistory, passive, subdomains, storedTechnology, related] =
    await Promise.all([
      domainChangeHistory(domain),
      passiveDnsForDomain(domain),
      subdomainsForDomain(domain),
      technologyHistory(domain),
      relatedDomainsForIds(domain, analyticsIds),
    ]);
  const now = new Date().toISOString();
  const technologyById = new Map(
    storedTechnology.map((record) => [record.technologyId, record]),
  );
  for (const technology of currentTechnologies) {
    const stored = technologyById.get(technology.id);
    technologyById.set(technology.id, {
      active: true,
      evidence: technology.evidence,
      firstSeen: stored?.firstSeen ?? now,
      lastSeen: now,
      source: stored?.source ?? "current-scan",
      technologyId: technology.id,
      technologyName: technology.name,
    });
  }

  return {
    changeHistory,
    passiveDns: passive.map((record) => ({
      ...record,
      currentlyPresent: currentDnsKeys.has(
        `${record.hostname}\u0000${record.recordType}\u0000${record.value}`,
      ),
    })),
    relatedDomains: related,
    subdomainHistory: subdomains.map((record) => ({
      ...record,
      currentlyPresent: currentSubdomains.has(record.hostname),
    })),
    technologyHistory: [...technologyById.values()].sort(
      (left, right) =>
        Number(right.active) - Number(left.active) ||
        right.lastSeen.localeCompare(left.lastSeen),
    ),
  };
}

export function mergePassiveDnsRows(
  rows: PassiveDnsRow[],
  currentKeys: ReadonlySet<string> | null,
): PassiveDnsHistoryRecord[] {
  const merged = new Map<string, PassiveDnsHistoryRecord>();
  for (const row of rows) {
    const key = `${row.hostname}\u0000${row.record_type}\u0000${row.value}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, {
        currentlyPresent: currentKeys?.has(key) ?? null,
        firstSeen: toIso(row.first_seen),
        hostname: row.hostname,
        lastSeen: toIso(row.last_seen),
        recordType: row.record_type,
        sources: [row.source],
        ttl: row.ttl,
        value: row.value,
      });
      continue;
    }
    existing.firstSeen =
      existing.firstSeen < toIso(row.first_seen)
        ? existing.firstSeen
        : toIso(row.first_seen);
    existing.lastSeen =
      existing.lastSeen > toIso(row.last_seen)
        ? existing.lastSeen
        : toIso(row.last_seen);
    existing.ttl = row.ttl;
    if (!existing.sources.includes(row.source)) {
      existing.sources.push(row.source);
    }
  }
  return [...merged.values()];
}

export function mergeSubdomainRows(
  rows: SubdomainRow[],
  currentHostnames: ReadonlySet<string> | null,
): SubdomainHistoryRecord[] {
  const merged = new Map<string, SubdomainHistoryRecord>();
  for (const row of rows) {
    const existing = merged.get(row.subdomain);
    if (!existing) {
      merged.set(row.subdomain, {
        currentlyPresent: currentHostnames?.has(row.subdomain) ?? null,
        firstSeen: toIso(row.first_seen),
        hostname: row.subdomain,
        lastSeen: toIso(row.last_seen),
        rootDomain: row.root_domain,
        sources: [row.source],
      });
      continue;
    }
    existing.firstSeen =
      existing.firstSeen < toIso(row.first_seen)
        ? existing.firstSeen
        : toIso(row.first_seen);
    existing.lastSeen =
      existing.lastSeen > toIso(row.last_seen)
        ? existing.lastSeen
        : toIso(row.last_seen);
    if (!existing.sources.includes(row.source)) {
      existing.sources.push(row.source);
    }
  }
  return [...merged.values()];
}

function passiveDnsUpsert(
  d1: D1Database,
  rows: PassiveDnsInsert[],
): D1PreparedStatement {
  return d1.prepare(`
    INSERT INTO passive_dns (
      id, hostname, root_domain, record_type, value, ttl,
      first_seen, last_seen, source
    )
    SELECT
      json_extract(value, '$.id'),
      json_extract(value, '$.hostname'),
      json_extract(value, '$.rootDomain'),
      json_extract(value, '$.recordType'),
      json_extract(value, '$.value'),
      json_extract(value, '$.ttl'),
      json_extract(value, '$.firstSeen'),
      json_extract(value, '$.lastSeen'),
      json_extract(value, '$.source')
    FROM json_each(?1)
    WHERE true
    ON CONFLICT(hostname, record_type, value, source) DO UPDATE SET
      ttl = excluded.ttl,
      last_seen = excluded.last_seen,
      root_domain = excluded.root_domain
  `).bind(JSON.stringify(rows));
}

function subdomainUpsert(
  d1: D1Database,
  rows: SubdomainInsert[],
): D1PreparedStatement {
  return d1.prepare(`
    INSERT INTO subdomain_index (
      id, subdomain, root_domain, source, first_seen, last_seen
    )
    SELECT
      json_extract(value, '$.id'),
      json_extract(value, '$.subdomain'),
      json_extract(value, '$.rootDomain'),
      json_extract(value, '$.source'),
      json_extract(value, '$.firstSeen'),
      json_extract(value, '$.lastSeen')
    FROM json_each(?1)
    WHERE true
    ON CONFLICT(subdomain, root_domain, source) DO UPDATE SET
      last_seen = excluded.last_seen
  `).bind(JSON.stringify(rows));
}

function passiveQueriesForStage(stage: ReconStageResult): DnsQueryResult[] {
  if (stage.stage === "foundation") return stage.foundation;
  if (stage.stage === "mail") return stage.mailRecords;
  if (stage.stage.startsWith("services-")) return stage.serviceRecords;
  if (stage.stage === "ct" || stage.stage.startsWith("dns-brute-")) {
    const discovered = new Set(
      (stage.intelligence?.subdomains ?? []).map((host) => host.hostname),
    );
    return (stage.dnsObservations ?? []).filter((query) =>
      discovered.has(query.name),
    );
  }
  return stage.dnsObservations ?? [];
}

function subdomainQueriesForStage(stage: ReconStageResult): DnsQueryResult[] {
  if (
    stage.stage === "foundation" ||
    stage.stage === "spf" ||
    stage.stage === "ct" ||
    stage.stage.startsWith("dns-brute-")
  ) {
    return [];
  }
  return passiveQueriesForStage(stage);
}

async function relatedDomainsForIds(
  domain: string,
  analyticsIds: string[],
): Promise<RelatedDomainCorrelation[]> {
  if (analyticsIds.length === 0) return [];
  await ensureSchema();
  const placeholders = analyticsIds.map(() => "?").join(", ");
  const rows = await getD1()
    .prepare(
      `
        SELECT analytics_id, type, domain, first_seen, last_seen
        FROM analytics_ids
        WHERE analytics_id IN (${placeholders}) AND domain <> ?
        ORDER BY last_seen DESC
        LIMIT ?
      `,
    )
    .bind(...analyticsIds, domain, MAX_HISTORY_ROWS)
    .all<AnalyticsRow>();
  return rows.results.map(analyticsCorrelation);
}

function analyticsCorrelation(row: AnalyticsRow): RelatedDomainCorrelation {
  return {
    analyticsId: row.analytics_id,
    analyticsType: row.type,
    confidence: "indicative",
    domain: row.domain,
    explanation:
      "This saved domain published the same analytics identifier. Shared public IDs can connect site operations, but do not prove common ownership.",
    firstSeen: toIso(row.first_seen),
    lastSeen: toIso(row.last_seen),
  };
}

function analyticsType(value: string): string {
  if (value.startsWith("GTM-")) return "Google Tag Manager";
  if (value.startsWith("UA-")) return "Google Analytics Universal";
  if (value.startsWith("AW-")) return "Google Ads";
  if (value.startsWith("G-")) return "Google Analytics 4";
  return "Analytics identifier";
}

function normalizeHostname(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

function dedupe<T>(values: T[], key: (value: T) => string): T[] {
  const seen = new Set<string>();
  return values.filter((value) => {
    const id = key(value);
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

async function stableId(value: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function parseJson<T>(value: string, fallback: T): T {
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function toIso(timestamp: number): string {
  return new Date(timestamp).toISOString();
}
