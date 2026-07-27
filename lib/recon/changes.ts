import type { ReconResult } from "./types";

export function detectChanges(
  previous: ReconResult | null,
  current: ReconResult,
): ReconResult["changes"] {
  if (
    !previous ||
    previous.schemaVersion !== 4 ||
    !Array.isArray(previous.technologies) ||
    !Array.isArray(previous.publicIntelligence?.subdomains) ||
    !previous.securityPosture?.overall ||
    !Array.isArray(previous.records?.foundation)
  ) {
    return [];
  }
  const changes: ReconResult["changes"] = [];
  const previousTechnologies = new Set(
    previous.technologies.map((technology) => technology.id),
  );
  const currentTechnologies = new Set(
    current.technologies.map((technology) => technology.id),
  );
  for (const technology of current.technologies) {
    if (!previousTechnologies.has(technology.id)) {
      changes.push({
        changeType: "technology",
        description: `Technology appeared: ${technology.name}.`,
      });
    }
  }
  for (const technology of previous.technologies) {
    if (!currentTechnologies.has(technology.id)) {
      changes.push({
        changeType: "technology",
        description: `Technology no longer observed: ${technology.name}.`,
      });
    }
  }

  const previousHosts = new Set(
    previous.publicIntelligence.subdomains.map((host) => host.hostname),
  );
  const currentHosts = new Set(
    current.publicIntelligence.subdomains.map((host) => host.hostname),
  );
  for (const hostname of currentHosts) {
    if (!previousHosts.has(hostname)) {
      changes.push({
        changeType: "subdomain",
        description: `Public hostname appeared: ${hostname}.`,
      });
    }
  }
  for (const hostname of previousHosts) {
    if (!currentHosts.has(hostname)) {
      changes.push({
        changeType: "subdomain",
        description: `Public hostname no longer observed: ${hostname}.`,
      });
    }
  }

  if (
    previous.securityPosture.overall.grade !==
      current.securityPosture.overall.grade ||
    previous.securityPosture.overall.score !==
      current.securityPosture.overall.score
  ) {
    changes.push({
      changeType: "posture",
      description:
        `Security posture changed from ${previous.securityPosture.overall.grade} ` +
        `(${previous.securityPosture.overall.score}) to ${current.securityPosture.overall.grade} ` +
        `(${current.securityPosture.overall.score}).`,
    });
  }

  for (const type of ["A", "AAAA", "MX", "NS"] as const) {
    const before = new Set(
      previous.records.foundation.flatMap((query) =>
        query.records
          .filter((record) => record.type === type)
          .map((record) => record.data),
      ),
    );
    const after = new Set(
      current.records.foundation.flatMap((query) =>
        query.records
          .filter((record) => record.type === type)
          .map((record) => record.data),
      ),
    );
    if (
      before.size !== after.size ||
      [...before].some((value) => !after.has(value))
    ) {
      changes.push({
        changeType: "dns",
        description: `${type} records changed.`,
      });
    }
  }
  return changes.slice(0, 200);
}
