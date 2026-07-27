import { ensureSchema, getD1 } from "@/db";
import type { DetectedProvider, SpfEvidence } from "@/lib/spf/catalog";
import type { SpfResolution } from "@/lib/spf/resolver";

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
  homepage: string | null;
  id: string;
  last_seen_at: number;
  name: string;
};

export type InventoryTool = {
  category: string;
  description: string;
  evidence: SpfEvidence[];
  firstSeenAt: string;
  homepage: string | null;
  id: string;
  lastSeenAt: string;
  name: string;
};

export type DomainInventoryItem = {
  addedAt: string;
  id: string;
  lastCheckedAt: string | null;
  lastError: string | null;
  lastSuccessAt: string | null;
  latestResult: SpfResolution | null;
  lookupCount: number;
  name: string;
  spfRecord: string | null;
  status: "error" | "healthy" | "no_spf" | "unchecked" | "warning";
  toolCount: number;
  tools: InventoryTool[];
  warningCount: number;
};

export type InventoryResponse = {
  domains: DomainInventoryItem[];
  summary: {
    domainCount: number;
    healthyCount: number;
    toolCount: number;
    warningCount: number;
  };
};

export async function listInventory(): Promise<InventoryResponse> {
  await ensureSchema();
  const d1 = getD1();
  const domainResult = await d1
    .prepare(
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
    )
    .all<DomainRow>();

  const domainRows = domainResult.results;
  if (domainRows.length === 0) {
    return {
      domains: [],
      summary: {
        domainCount: 0,
        healthyCount: 0,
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
          t.id, t.name, t.category, t.description, t.homepage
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
      evidence: parseJson<SpfEvidence[]>(tool.evidence_json, []),
      firstSeenAt: toIso(tool.first_seen_at) as string,
      homepage: tool.homepage,
      id: tool.id,
      lastSeenAt: toIso(tool.last_seen_at) as string,
      name: tool.name,
    });
    toolsByDomain.set(tool.domain_id, current);
  }

  const domains = domainRows.map((row) => ({
    addedAt: toIso(row.added_at) as string,
    id: row.id,
    lastCheckedAt: toIso(row.last_checked_at),
    lastError: row.last_error,
    lastSuccessAt: toIso(row.last_success_at),
    latestResult: parseJson<SpfResolution | null>(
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
    domains,
    summary: {
      domainCount: domains.length,
      healthyCount: domains.filter((domain) => domain.status === "healthy").length,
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

export async function saveResolution(
  resolution: SpfResolution,
  durationMs: number,
): Promise<DomainInventoryItem> {
  await ensureSchema();
  const d1 = getD1();
  const now = Date.now();
  const domainId = await stableDomainId(resolution.checkedDomain);
  const checkId = crypto.randomUUID();
  const resultJson = JSON.stringify(resolution);
  const successfulLookup = resolution.status !== "error";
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
        resolution.rootRecord,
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
        resolution.rootRecord,
        resolution.status,
        now,
        successfulLookup ? 1 : 0,
        resolution.error,
        resolution.lookupCount,
        resolution.providers.length,
        resolution.warnings.length,
        resultJson,
        domainId,
      ),
  ];

  if (successfulLookup) {
    statements.push(
      d1
        .prepare("UPDATE domain_tools SET active = 0 WHERE domain_id = ?1")
        .bind(domainId),
    );

    for (const provider of resolution.providers) {
      statements.push(...providerStatements(d1, domainId, provider, now));
    }
  }

  await d1.batch(statements);
  const inventory = await listInventory();
  const saved = inventory.domains.find((domain) => domain.id === domainId);
  if (!saved) {
    throw new Error("The completed SPF check could not be read back from storage.");
  }
  return saved;
}

function providerStatements(
  d1: D1Database,
  domainId: string,
  provider: DetectedProvider,
  now: number,
): D1PreparedStatement[] {
  return [
    d1
      .prepare(
        `
          INSERT INTO tools (id, name, category, description, homepage)
          VALUES (?1, ?2, ?3, ?4, ?5)
          ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            category = excluded.category,
            description = excluded.description,
            homepage = excluded.homepage
        `,
      )
      .bind(
        provider.id,
        provider.name,
        provider.category,
        provider.description,
        provider.homepage,
      ),
    d1
      .prepare(
        `
          INSERT INTO domain_tools (
            domain_id, tool_id, evidence_json, first_seen_at, last_seen_at, active
          )
          VALUES (?1, ?2, ?3, ?4, ?4, 1)
          ON CONFLICT(domain_id, tool_id) DO UPDATE SET
            evidence_json = excluded.evidence_json,
            last_seen_at = excluded.last_seen_at,
            active = 1
        `,
      )
      .bind(domainId, provider.id, JSON.stringify(provider.evidence), now),
  ];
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
