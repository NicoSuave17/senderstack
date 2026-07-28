import { ensureSchema, getD1 } from "@/db";
import type { SpfEvidence } from "@/lib/spf/catalog";
import type { SpfResolution } from "@/lib/spf/resolver";
import type {
  DetectedTechnology,
  ReconResult,
  TechnologyEvidence,
} from "@/lib/recon/types";
import { detectChanges } from "@/lib/recon/changes";
import { completedResultHistoryStatements } from "@/lib/history";
import { reconcileCataloguedLearningCandidates } from "@/lib/learning";

type DomainRow = {
  added_at: number;
  id: string;
  last_checked_at: number | null;
  last_error: string | null;
  last_success_at: number | null;
  latest_result_json: string | null;
  lookup_count: number;
  name: string;
  spf_record: string | null;
  status: DomainInventoryItem["status"];
  tool_count: number;
  warning_count: number;
};

type ToolRow = {
  category: string;
  description: string;
  domain_id: string;
  evidence_json: string;
  first_seen_at: number;
  has_login: number | null;
  homepage: string | null;
  id: string;
  last_seen_at: number;
  name: string;
  severity: string | null;
};

export type InventoryTool = {
  category: string;
  description: string;
  evidence: Array<SpfEvidence | TechnologyEvidence>;
  firstSeenAt: string;
  hasLogin: boolean | null;
  homepage: string | null;
  id: string;
  lastSeenAt: string;
  name: string;
  severity: string | null;
};

export type DomainInventoryItem = {
  addedAt: string;
  id: string;
  lastCheckedAt: string | null;
  lastError: string | null;
  lastSuccessAt: string | null;
  latestResult: ReconResult | SpfResolution | null;
  lookupCount: number;
  name: string;
  spfRecord: string | null;
  status: "error" | "healthy" | "no_spf" | "unchecked" | "warning";
  toolCount: number;
  tools: InventoryTool[];
  warningCount: number;
};

export type InventoryResponse = {
  canReviewLearning: boolean;
  domains: DomainInventoryItem[];
  summary: {
    domainCount: number;
    healthyCount: number;
    learningCandidateCount: number;
    toolCount: number;
    warningCount: number;
  };
};

export async function listInventory(
  userId: string | null = null,
  canReviewLearning = false,
): Promise<InventoryResponse> {
  await ensureSchema();
  if (canReviewLearning) {
    await reconcileCataloguedLearningCandidates();
  }
  const d1 = getD1();
  const domainQuery = userId
    ? d1
        .prepare(
          `
        SELECT
          d.id, d.name, d.spf_record, d.status, d.added_at, d.last_checked_at,
          d.last_success_at, d.last_error, d.lookup_count, d.tool_count,
          d.warning_count, d.latest_result_json
        FROM user_domains ud
        INNER JOIN domains d ON d.id = ud.domain_id
        WHERE ud.user_id = ?1
        ORDER BY
          CASE WHEN d.last_checked_at IS NULL THEN 1 ELSE 0 END,
          d.last_checked_at DESC,
          d.name ASC
        LIMIT 250
      `,
        )
        .bind(userId)
    : d1.prepare(
        `
          SELECT
            id, name, spf_record, status, added_at, last_checked_at,
            last_success_at, last_error, lookup_count, tool_count,
            warning_count, latest_result_json
          FROM domains
          ORDER BY
            CASE WHEN last_checked_at IS NULL THEN 1 ELSE 0 END,
            last_checked_at DESC,
            name ASC
          LIMIT 250
        `,
      );
  const domainResult = await domainQuery.all<DomainRow>();
  const learningCount = canReviewLearning
    ? await d1
        .prepare(
          "SELECT COUNT(*) AS count FROM fingerprint_observations WHERE status = 'observed'",
        )
        .first<{ count: number }>()
    : null;

  const domainRows = domainResult.results;
  if (domainRows.length === 0) {
    return {
      canReviewLearning,
      domains: [],
      summary: {
        domainCount: 0,
        healthyCount: 0,
        learningCandidateCount: learningCount?.count ?? 0,
        toolCount: 0,
        warningCount: 0,
      },
    };
  }

  const placeholders = domainRows.map(() => "?").join(", ");
  const toolResult = await d1
    .prepare(
      `
        SELECT
          dt.domain_id, dt.evidence_json, dt.first_seen_at, dt.last_seen_at,
          t.id, t.name, t.category, t.description, t.homepage, t.has_login,
          t.severity
        FROM domain_tools dt
        INNER JOIN tools t ON t.id = dt.tool_id
        WHERE dt.active = 1 AND dt.domain_id IN (${placeholders})
        ORDER BY t.name ASC
      `,
    )
    .bind(...domainRows.map((row) => row.id))
    .all<ToolRow>();

  const toolsByDomain = new Map<string, InventoryTool[]>();
  for (const tool of toolResult.results) {
    const current = toolsByDomain.get(tool.domain_id) ?? [];
    current.push({
      category: tool.category,
      description: tool.description,
      evidence: parseJson<Array<SpfEvidence | TechnologyEvidence>>(
        tool.evidence_json,
        [],
      ),
      firstSeenAt: toIso(tool.first_seen_at) as string,
      hasLogin:
        tool.has_login === null ? null : Boolean(tool.has_login),
      homepage: tool.homepage,
      id: tool.id,
      lastSeenAt: toIso(tool.last_seen_at) as string,
      name: tool.name,
      severity: tool.severity,
    });
    toolsByDomain.set(tool.domain_id, current);
  }

  const domains = domainRows.map((row) => ({
    addedAt: toIso(row.added_at) as string,
    id: row.id,
    lastCheckedAt: toIso(row.last_checked_at),
    lastError: row.last_error,
    lastSuccessAt: toIso(row.last_success_at),
    latestResult: parseJson<ReconResult | SpfResolution | null>(
      row.latest_result_json,
      null,
    ),
    lookupCount: row.lookup_count,
    name: row.name,
    spfRecord: row.spf_record,
    status: row.status,
    toolCount: row.tool_count,
    tools: toolsByDomain.get(row.id) ?? [],
    warningCount: row.warning_count,
  }));

  const uniqueTools = new Set(
    domains.flatMap((domain) => domain.tools.map((tool) => tool.id)),
  );

  return {
    canReviewLearning,
    domains,
    summary: {
      domainCount: domains.length,
      healthyCount: domains.filter((domain) => domain.status === "healthy").length,
      learningCandidateCount: learningCount?.count ?? 0,
      toolCount: uniqueTools.size,
      warningCount: domains.filter(
        (domain) =>
          domain.status === "warning" ||
          domain.status === "error" ||
          domain.status === "no_spf",
      ).length,
    },
  };
}

export async function saveReconResult(
  resolution: ReconResult,
  durationMs: number,
  scanId?: string,
): Promise<DomainInventoryItem> {
  await ensureSchema();
  const d1 = getD1();
  const now = Date.now();
  const successfulLookup = resolution.status !== "error";
  if (successfulLookup) {
    refreshTechnologyHistory(resolution, now);
  }
  const domainId = await stableDomainId(resolution.checkedDomain);
  const checkId = crypto.randomUUID();
  const previousCheck = await d1
    .prepare(
      `
        SELECT id, result_json
        FROM checks
        WHERE domain_id = ?1
        ORDER BY checked_at DESC
        LIMIT 1
      `,
    )
    .bind(domainId)
    .first<{ id: string; result_json: string }>();
  const previousResult = parseJson<ReconResult | null>(
    previousCheck?.result_json ?? null,
    null,
  );
  if (successfulLookup) {
    refreshApiSurfaceHistory(resolution, previousResult, now);
    refreshNetworkEvidenceHistory(resolution, previousResult, now);
  }
  const scanOwner = scanId
    ? await d1
        .prepare("SELECT user_id FROM recon_scans WHERE id = ?1")
        .bind(scanId)
        .first<{ user_id: string | null }>()
    : null;
  resolution.changes = detectChanges(
    previousResult,
    resolution,
  );
  const resultJson = JSON.stringify(resolution);
  const statements: D1PreparedStatement[] = [
    d1
      .prepare(
        `
          INSERT INTO domains (id, name, status, added_at)
          VALUES (?1, ?2, 'unchecked', ?3)
          ON CONFLICT(name) DO NOTHING
        `,
      )
      .bind(domainId, resolution.checkedDomain, now),
    d1
      .prepare(
        `
          INSERT INTO checks (
            id, domain_id, checked_at, status, root_record,
            lookup_count, duration_ms, error, result_json
          )
          VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        `,
      )
      .bind(
        checkId,
        domainId,
        now,
        resolution.status,
        resolution.spf.rootRecord,
        resolution.lookupCount,
        durationMs,
        resolution.error,
        resultJson,
      ),
    d1
      .prepare(
        `
          UPDATE domains
          SET
            spf_record = ?1,
            status = ?2,
            last_checked_at = ?3,
            last_success_at = CASE WHEN ?4 = 1 THEN ?3 ELSE last_success_at END,
            last_error = ?5,
            lookup_count = ?6,
            tool_count = ?7,
            warning_count = ?8,
            latest_result_json = ?9
          WHERE id = ?10
        `,
      )
      .bind(
        resolution.spf.rootRecord,
        resolution.status,
        now,
        successfulLookup ? 1 : 0,
        resolution.error,
        resolution.lookupCount,
        resolution.technologies.length,
        resolution.warnings.length,
        resultJson,
        domainId,
      ),
  ];

  if (scanId) {
    statements.push(
      d1
        .prepare(
          `
            UPDATE recon_scans
            SET status = 'complete', result_json = ?1, updated_at = ?2
            WHERE id = ?3 AND domain = ?4
          `,
        )
        .bind(resultJson, now, scanId, resolution.checkedDomain),
    );
  }

  if (scanOwner?.user_id) {
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO user_domains (
              user_id, domain_id, first_requested_at, last_requested_at
            )
            VALUES (?1, ?2, ?3, ?3)
            ON CONFLICT(user_id, domain_id) DO UPDATE SET
              last_requested_at = excluded.last_requested_at
          `,
        )
        .bind(scanOwner.user_id, domainId, now),
    );
  }

  if (successfulLookup) {
    statements.push(
      d1
        .prepare("UPDATE domain_tools SET active = 0 WHERE domain_id = ?1")
        .bind(domainId),
    );

    statements.push(
      ...technologyStatements(
        d1,
        domainId,
        resolution.technologies,
        now,
      ),
    );
    statements.push(
      ...(await intelligenceStatements(d1, domainId, resolution, now)),
    );
    statements.push(
      ...(await completedResultHistoryStatements(
        d1,
        resolution.checkedDomain,
        resolution.technologies,
        resolution.publicIntelligence.web.analyticsIds,
        now,
      )),
    );
    statements.push(
      ...changeStatements(
        d1,
        domainId,
        checkId,
        previousCheck?.id ?? null,
        resolution,
        now,
      ),
    );
  }

  await d1.batch(statements);
  const inventory = await listInventory(scanOwner?.user_id ?? null);
  const saved = inventory.domains.find((domain) => domain.id === domainId);
  if (!saved) {
    throw new Error(
      "The completed domain intelligence scan could not be read back from storage.",
    );
  }
  return saved;
}

function technologyStatements(
  d1: D1Database,
  domainId: string,
  technologies: DetectedTechnology[],
  now: number,
): D1PreparedStatement[] {
  const statements: D1PreparedStatement[] = [];

  for (const chunk of chunks(technologies, 14)) {
    const values = chunk.map(() => "(?, ?, ?, ?, ?, ?, ?)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO tools (
              id, name, category, description, homepage, has_login, severity
            )
            VALUES ${values}
            ON CONFLICT(id) DO UPDATE SET
              name = excluded.name,
              category = excluded.category,
              description = excluded.description,
              homepage = excluded.homepage,
              has_login = excluded.has_login,
              severity = excluded.severity
          `,
        )
        .bind(
          ...chunk.flatMap((technology) => [
            technology.id,
            technology.name,
            technology.category,
            technology.description,
            technology.homepage,
            technology.hasLogin === null
              ? null
              : technology.hasLogin
                ? 1
                : 0,
            technology.severity ?? null,
          ]),
        ),
    );
  }

  for (const chunk of chunks(technologies, 20)) {
    const values = chunk.map(() => "(?, ?, ?, ?, ?, 1)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO domain_tools (
              domain_id, tool_id, evidence_json, first_seen_at,
              last_seen_at, active
            )
            VALUES ${values}
            ON CONFLICT(domain_id, tool_id) DO UPDATE SET
              evidence_json = excluded.evidence_json,
              last_seen_at = excluded.last_seen_at,
              active = 1
          `,
        )
        .bind(
          ...chunk.flatMap((technology) => [
            domainId,
            technology.id,
            JSON.stringify(technology.evidence),
            now,
            now,
          ]),
        ),
    );
  }

  return statements;
}

async function intelligenceStatements(
  d1: D1Database,
  domainId: string,
  resolution: ReconResult,
  now: number,
): Promise<D1PreparedStatement[]> {
  const statements: D1PreparedStatement[] = [];
  const intelligence = resolution.publicIntelligence;

  for (const chunk of chunks(intelligence.subdomains, 8)) {
    const values = chunk.map(() => "(?, ?, ?, ?, ?, ?, ?, ?, ?)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO ct_subdomains (
              domain_id, subdomain, source, addresses_json, cname,
              first_seen_in_ct, last_seen_in_ct, sensitive, last_checked_at
            )
            VALUES ${values}
            ON CONFLICT(domain_id, subdomain) DO UPDATE SET
              source = excluded.source,
              addresses_json = excluded.addresses_json,
              cname = excluded.cname,
              first_seen_in_ct = COALESCE(
                ct_subdomains.first_seen_in_ct,
                excluded.first_seen_in_ct
              ),
              last_seen_in_ct = COALESCE(
                excluded.last_seen_in_ct,
                ct_subdomains.last_seen_in_ct
              ),
              sensitive = excluded.sensitive,
              last_checked_at = excluded.last_checked_at
          `,
        )
        .bind(
          ...chunk.flatMap((host) => [
            domainId,
            host.hostname,
            host.source,
            JSON.stringify(host.addresses),
            host.cname,
            host.firstSeen,
            host.lastSeen,
            host.sensitive ? 1 : 0,
            now,
          ]),
        ),
    );
  }

  for (const chunk of chunks(intelligence.asns, 10)) {
    const values = chunk.map(() => "(?, ?, ?, ?, ?, ?, ?, ?)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO domain_asns (
              domain_id, asn, org_name, prefix, classification, source_ip,
              first_seen_at, last_seen_at
            )
            VALUES ${values}
            ON CONFLICT(domain_id, asn, prefix) DO UPDATE SET
              org_name = excluded.org_name,
              classification = excluded.classification,
              source_ip = excluded.source_ip,
              last_seen_at = excluded.last_seen_at
          `,
        )
        .bind(
          ...chunk.flatMap((record) => [
            domainId,
            record.asn,
            record.orgName,
            record.prefix,
            record.classification,
            record.sourceIp,
            now,
            now,
          ]),
        ),
    );
  }

  for (const chunk of chunks(intelligence.certificates, 9)) {
    const values = chunk.map(() => "(?, ?, ?, ?, ?, ?, ?, ?, ?)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO domain_certificates (
              domain_id, source, subject, issuer, expires_at, grade, sans_json,
              first_seen_at, last_seen_at
            )
            VALUES ${values}
            ON CONFLICT(domain_id, source, subject) DO UPDATE SET
              issuer = excluded.issuer,
              expires_at = excluded.expires_at,
              grade = excluded.grade,
              sans_json = excluded.sans_json,
              last_seen_at = excluded.last_seen_at
          `,
        )
        .bind(
          ...chunk.flatMap((certificate) => [
            domainId,
            certificate.source,
            certificate.subject ?? "",
            certificate.issuer,
            certificate.expiresAt,
            certificate.grade,
            JSON.stringify(certificate.sans),
            now,
            now,
          ]),
        ),
    );
  }

  if (intelligence.whois) {
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO domain_whois (
              domain_id, organization, registrar, created_at, expires_at,
              updated_at, name_servers_json, last_checked_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(domain_id) DO UPDATE SET
              organization = excluded.organization,
              registrar = excluded.registrar,
              created_at = excluded.created_at,
              expires_at = excluded.expires_at,
              updated_at = excluded.updated_at,
              name_servers_json = excluded.name_servers_json,
              last_checked_at = excluded.last_checked_at
          `,
        )
        .bind(
          domainId,
          intelligence.whois.organization,
          intelligence.whois.registrar,
          intelligence.whois.createdAt,
          intelligence.whois.expiresAt,
          intelligence.whois.updatedAt,
          JSON.stringify(intelligence.whois.nameServers),
          now,
        ),
    );
  }

  const fingerprintRows = await Promise.all(
    intelligence.unknownFingerprints.map(async (fingerprint) => ({
      ...fingerprint,
      id: await stableDomainId(
        `${fingerprint.fingerprintType}:${fingerprint.value}`,
      ),
    })),
  );
  for (const chunk of chunks(fingerprintRows, 12)) {
    const values = chunk.map(() => "(?, ?, ?, ?, 'observed', ?, ?, 1)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO fingerprint_observations (
              id, fingerprint_type, value, sample, status, first_seen_at,
              last_seen_at, domain_count
            )
            VALUES ${values}
            ON CONFLICT(fingerprint_type, value) DO UPDATE SET
              sample = excluded.sample,
              last_seen_at = excluded.last_seen_at
          `,
        )
        .bind(
          ...chunk.flatMap((fingerprint) => [
            fingerprint.id,
            fingerprint.fingerprintType,
            fingerprint.value,
            fingerprint.sample,
            now,
            now,
          ]),
        ),
    );
  }
  for (const chunk of chunks(fingerprintRows, 20)) {
    const values = chunk.map(() => "(?, ?, ?, ?)").join(", ");
    statements.push(
      d1
        .prepare(
          `
            INSERT INTO domain_fingerprint_observations (
              domain_id, fingerprint_id, first_seen_at, last_seen_at
            )
            VALUES ${values}
            ON CONFLICT(domain_id, fingerprint_id) DO UPDATE SET
              last_seen_at = excluded.last_seen_at
          `,
        )
        .bind(
          ...chunk.flatMap((fingerprint) => [
            domainId,
            fingerprint.id,
            now,
            now,
          ]),
        ),
    );
    const placeholders = chunk.map(() => "?").join(", ");
    statements.push(
      d1
        .prepare(
          `
            UPDATE fingerprint_observations
            SET domain_count = (
              SELECT COUNT(*)
              FROM domain_fingerprint_observations dfo
              WHERE dfo.fingerprint_id = fingerprint_observations.id
            )
            WHERE id IN (${placeholders})
          `,
        )
        .bind(...chunk.map((fingerprint) => fingerprint.id)),
    );
  }
  return statements;
}

function changeStatements(
  d1: D1Database,
  domainId: string,
  checkId: string,
  previousCheckId: string | null,
  resolution: ReconResult,
  now: number,
): D1PreparedStatement[] {
  return resolution.changes.map((change) =>
    d1
      .prepare(
        `
          INSERT INTO domain_changes (
            id, domain_id, change_type, description, detected_at,
            previous_check_id, current_check_id
          )
          VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        `,
      )
      .bind(
        crypto.randomUUID(),
        domainId,
        change.changeType,
        change.description,
        now,
        previousCheckId,
        checkId,
      ),
  );
}

function chunks<T>(values: T[], size: number): T[][] {
  const result: T[][] = [];
  for (let index = 0; index < values.length; index += size) {
    result.push(values.slice(index, index + size));
  }
  return result;
}

function refreshTechnologyHistory(
  resolution: ReconResult,
  observedAt: number,
): void {
  const observedAtIso = new Date(observedAt).toISOString();
  const history = new Map(
    (resolution.publicIntelligence.technologyHistory ?? []).map((record) => [
      record.technologyId,
      { ...record, active: false },
    ]),
  );
  for (const technology of resolution.technologies) {
    const previous = history.get(technology.id);
    history.set(technology.id, {
      active: true,
      evidence: technology.evidence,
      firstSeen: previous?.firstSeen ?? observedAtIso,
      lastSeen: observedAtIso,
      source: previous?.source ?? "customer-scan",
      technologyId: technology.id,
      technologyName: technology.name,
    });
  }
  resolution.publicIntelligence.technologyHistory = [...history.values()].sort(
    (left, right) =>
      Number(right.active) - Number(left.active) ||
      right.lastSeen.localeCompare(left.lastSeen),
  );
}

function refreshApiSurfaceHistory(
  resolution: ReconResult,
  previousResult: ReconResult | null,
  observedAt: number,
): void {
  const current = resolution.publicIntelligence.web.apiSurface;
  if (!current) return;
  const observedAtIso = new Date(observedAt).toISOString();
  const previous = previousResult?.publicIntelligence.web.apiSurface ?? [];
  for (const endpoint of current) {
    const earlier = previous.find(
      (candidate) =>
        candidate.urlTemplate === endpoint.urlTemplate &&
        candidate.protocol === endpoint.protocol &&
        (candidate.method === endpoint.method ||
          candidate.method === null ||
          endpoint.method === null),
    );
    endpoint.firstSeenAt =
      earlier && earlier.firstSeenAt < endpoint.firstSeenAt
        ? earlier.firstSeenAt
        : endpoint.firstSeenAt;
    endpoint.lastSeenAt = observedAtIso;
  }
}

function refreshNetworkEvidenceHistory(
  resolution: ReconResult,
  previousResult: ReconResult | null,
  observedAt: number,
): void {
  const current = resolution.publicIntelligence.web.networkRequests;
  if (!current) return;
  const observedAtIso = new Date(observedAt).toISOString();
  const previous =
    previousResult?.publicIntelligence.web.networkRequests ?? [];
  for (const request of current) {
    const earlier = previous.find(
      (candidate) =>
        candidate.method === request.method &&
        candidate.urlTemplate === request.urlTemplate,
    );
    request.firstSeenAt =
      earlier && earlier.firstSeenAt < request.firstSeenAt
        ? earlier.firstSeenAt
        : request.firstSeenAt;
    request.lastSeenAt = observedAtIso;
  }
}

async function stableDomainId(domain: string): Promise<string> {
  const bytes = new TextEncoder().encode(domain);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function parseJson<T>(value: string | null, fallback: T): T {
  if (!value) return fallback;
  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

function toIso(timestamp: number | null): string | null {
  return timestamp === null ? null : new Date(timestamp).toISOString();
}
