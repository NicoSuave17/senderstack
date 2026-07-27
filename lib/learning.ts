import { ensureSchema, getD1 } from "@/db";
import { mergeTechnologies, technologyFromEvidence } from "@/lib/recon/catalog";
import type {
  DetectedTechnology,
  TechnologyCategory,
  TechnologyEvidence,
  UnknownFingerprint,
} from "@/lib/recon/types";

export type LearningCandidate = {
  approvedAt: string | null;
  category: string | null;
  description: string | null;
  domainCount: number;
  fingerprintType: UnknownFingerprint["fingerprintType"];
  firstSeenAt: string;
  homepage: string | null;
  id: string;
  lastSeenAt: string;
  providerId: string | null;
  providerName: string | null;
  sample: string;
  status: "approved" | "dismissed" | "observed";
  value: string;
};

type LearningRow = {
  approved_at: number | null;
  category: string | null;
  description: string | null;
  domain_count: number;
  fingerprint_type: UnknownFingerprint["fingerprintType"];
  first_seen_at: number;
  homepage: string | null;
  id: string;
  last_seen_at: number;
  provider_id: string | null;
  provider_name: string | null;
  sample: string;
  status: LearningCandidate["status"];
  value: string;
};

export async function listLearningCandidates(
  limit = 100,
): Promise<LearningCandidate[]> {
  await ensureSchema();
  const result = await getD1()
    .prepare(
      `
        SELECT
          id, fingerprint_type, value, sample, status, first_seen_at,
          last_seen_at, domain_count, provider_id, provider_name, category,
          description, homepage, approved_at
        FROM fingerprint_observations
        ORDER BY
          CASE status WHEN 'observed' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
          domain_count DESC,
          last_seen_at DESC
        LIMIT ?1
      `,
    )
    .bind(Math.max(1, Math.min(250, limit)))
    .all<LearningRow>();
  return result.results.map(fromLearningRow);
}

export async function reviewLearningCandidate(input: {
  action: "approve" | "dismiss";
  category?: TechnologyCategory;
  description?: string;
  fingerprintId: string;
  homepage?: string | null;
  providerId?: string;
  providerName?: string;
}): Promise<LearningCandidate> {
  await ensureSchema();
  if (!/^[a-f0-9]{64}$/.test(input.fingerprintId)) {
    throw new Error("fingerprintId is invalid.");
  }
  const d1 = getD1();
  if (input.action === "dismiss") {
    await d1
      .prepare(
        `
          UPDATE fingerprint_observations
          SET status = 'dismissed', approved_at = NULL
          WHERE id = ?1
        `,
      )
      .bind(input.fingerprintId)
      .run();
  } else {
    if (
      !input.category ||
      !input.providerName?.trim() ||
      !input.description?.trim()
    ) {
      throw new Error(
        "providerName, category, and description are required for approval.",
      );
    }
    const providerId =
      input.providerId?.trim() || slug(input.providerName);
    if (!/^[a-z0-9][a-z0-9-]{1,99}$/.test(providerId)) {
      throw new Error("providerId must be a lowercase catalog identifier.");
    }
    const homepage = validateHomepage(input.homepage ?? null);
    await d1
      .prepare(
        `
          UPDATE fingerprint_observations
          SET
            status = 'approved',
            provider_id = ?1,
            provider_name = ?2,
            category = ?3,
            description = ?4,
            homepage = ?5,
            approved_at = ?6
          WHERE id = ?7
        `,
      )
      .bind(
        providerId,
        input.providerName.trim().slice(0, 120),
        input.category,
        input.description.trim().slice(0, 500),
        homepage,
        Date.now(),
        input.fingerprintId,
      )
      .run();
  }
  const row = await d1
    .prepare(
      `
        SELECT
          id, fingerprint_type, value, sample, status, first_seen_at,
          last_seen_at, domain_count, provider_id, provider_name, category,
          description, homepage, approved_at
        FROM fingerprint_observations
        WHERE id = ?1
      `,
    )
    .bind(input.fingerprintId)
    .first<LearningRow>();
  if (!row) throw new Error("Learning candidate was not found.");
  return fromLearningRow(row);
}

export async function applyApprovedFingerprints(
  observations: UnknownFingerprint[],
): Promise<DetectedTechnology[]> {
  if (observations.length === 0) return [];
  await ensureSchema();
  const approved = await getD1()
    .prepare(
      `
        SELECT
          id, fingerprint_type, value, sample, status, first_seen_at,
          last_seen_at, domain_count, provider_id, provider_name, category,
          description, homepage, approved_at
        FROM fingerprint_observations
        WHERE status = 'approved'
        ORDER BY domain_count DESC
        LIMIT 1000
      `,
    )
    .all<LearningRow>();
  const rules = new Map(
    approved.results.map((row) => [
      `${row.fingerprint_type}:${row.value}`,
      row,
    ]),
  );
  return mergeTechnologies(
    observations.flatMap((observation) => {
      const rule = rules.get(
        `${observation.fingerprintType}:${observation.value}`,
      );
      if (
        !rule?.provider_id ||
        !rule.provider_name ||
        !rule.category ||
        !rule.description
      ) {
        return [];
      }
      return [
        technologyFromEvidence(
          {
            category: rule.category as TechnologyCategory,
            description: rule.description,
            hasLogin: null,
            homepage: rule.homepage,
            id: rule.provider_id,
            name: rule.provider_name,
          },
          learnedEvidence(observation),
        ),
      ];
    }),
  );
}

function learnedEvidence(
  observation: UnknownFingerprint,
): TechnologyEvidence {
  const mapping: Record<
    UnknownFingerprint["fingerprintType"],
    Pick<TechnologyEvidence, "recordType" | "signal">
  > = {
    "cname-suffix": { recordType: "CNAME", signal: "cname" },
    "cookie-name": { recordType: "HTTP", signal: "cookie" },
    header: { recordType: "HTTP", signal: "header" },
    "mx-suffix": { recordType: "MX", signal: "mx" },
    "ns-suffix": { recordType: "NS", signal: "ns" },
    "script-host": { recordType: "HTML", signal: "script-src" },
    "txt-prefix": { recordType: "TXT", signal: "txt" },
  };
  return {
    confidence: "strong",
    match: observation.value,
    meaning:
      "This fingerprint was previously observed, reviewed, and approved in SenderStack's evidence catalog.",
    query: "approved learned fingerprint catalog",
    recordType: mapping[observation.fingerprintType].recordType,
    signal: mapping[observation.fingerprintType].signal,
    value: observation.sample,
  };
}

function fromLearningRow(row: LearningRow): LearningCandidate {
  return {
    approvedAt:
      row.approved_at === null
        ? null
        : new Date(row.approved_at).toISOString(),
    category: row.category,
    description: row.description,
    domainCount: row.domain_count,
    fingerprintType: row.fingerprint_type,
    firstSeenAt: new Date(row.first_seen_at).toISOString(),
    homepage: row.homepage,
    id: row.id,
    lastSeenAt: new Date(row.last_seen_at).toISOString(),
    providerId: row.provider_id,
    providerName: row.provider_name,
    sample: row.sample,
    status: row.status,
    value: row.value,
  };
}

function validateHomepage(value: string | null): string | null {
  if (!value?.trim()) return null;
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("homepage must be a credential-free HTTPS URL.");
  }
  return url.toString();
}

function slug(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 100);
}
