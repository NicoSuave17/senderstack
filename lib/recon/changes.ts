import type { ReconResult } from "./types";
import { classifyWarning } from "@/lib/reporting";

export function detectChanges(
  previous: ReconResult | null,
  current: ReconResult,
): ReconResult["changes"] {
  if (
    !previous ||
    previous.schemaVersion < 4 ||
    !Array.isArray(previous.technologies) ||
    !Array.isArray(previous.publicIntelligence?.subdomains) ||
    !previous.securityPosture?.overall ||
    !Array.isArray(previous.records?.foundation)
  ) {
    return [];
  }
  const changes: ReconResult["changes"] = [];
  const observedAt = current.checkedAt;
  const previousTechnologies = new Set(
    previous.technologies.map((technology) => technology.id),
  );
  const currentTechnologies = new Set(
    current.technologies.map((technology) => technology.id),
  );
  for (const technology of current.technologies) {
    if (!previousTechnologies.has(technology.id)) {
      changes.push({
        after: technology.name,
        before: null,
        changeType: "technology",
        confidence: strongestConfidence(technology),
        description: `Technology appeared: ${technology.name}.`,
        entityId: technology.id,
        entityName: technology.name,
        observedAt,
        state: "appeared",
      });
    }
  }
  for (const technology of previous.technologies) {
    if (!currentTechnologies.has(technology.id)) {
      const comparisonWithheld = technologyCoverageLimited(
        technology.evidence.map((evidence) => evidence.signal),
        current,
      );
      changes.push({
        after: null,
        before: technology.name,
        changeType: "technology",
        confidence: comparisonWithheld ? "indicative" : "strong",
        description: comparisonWithheld
          ? `Technology could not be compared reliably: ${technology.name}. Current source coverage was incomplete.`
          : `Technology no longer observed: ${technology.name}.`,
        entityId: technology.id,
        entityName: technology.name,
        observedAt,
        state: comparisonWithheld
          ? "comparison_withheld"
          : "no_longer_observed",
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
        after: hostname,
        before: null,
        changeType: "subdomain",
        confidence: "strong",
        description: `Public hostname appeared: ${hostname}.`,
        entityId: hostname,
        entityName: hostname,
        observedAt,
        state: "appeared",
      });
    }
  }
  for (const previousHost of previous.publicIntelligence.subdomains) {
    if (!currentHosts.has(previousHost.hostname)) {
      const comparisonWithheld = subdomainCoverageLimited(
        previousHost.source,
        current,
      );
      changes.push({
        after: null,
        before: previousHost.hostname,
        changeType: "subdomain",
        confidence: comparisonWithheld ? "indicative" : "strong",
        description: comparisonWithheld
          ? `Public hostname could not be compared reliably: ${previousHost.hostname}. The ${previousHost.source} source was incomplete.`
          : `Public hostname no longer observed: ${previousHost.hostname}.`,
        entityId: previousHost.hostname,
        entityName: previousHost.hostname,
        observedAt,
        state: comparisonWithheld
          ? "comparison_withheld"
          : "no_longer_observed",
      });
    }
  }

  const postureComparisonWithheld = postureCoverageLimited(current);
  if (
    !postureComparisonWithheld &&
    previous.securityPosture.overall.grade !==
      current.securityPosture.overall.grade ||
    (!postureComparisonWithheld &&
      previous.securityPosture.overall.score !==
        current.securityPosture.overall.score)
  ) {
    changes.push({
      after: `${current.securityPosture.overall.grade} (${current.securityPosture.overall.score})`,
      before: `${previous.securityPosture.overall.grade} (${previous.securityPosture.overall.score})`,
      changeType: "posture",
      confidence: "strong",
      description:
        `Security posture changed from ${previous.securityPosture.overall.grade} ` +
        `(${previous.securityPosture.overall.score}) to ${current.securityPosture.overall.grade} ` +
        `(${current.securityPosture.overall.score}).`,
      entityId: "security-posture",
      entityName: "Security posture",
      observedAt,
      state: "changed",
    });
  }

  const dnsComparisonWithheld = dnsCoverageLimited(current);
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
        after: [...after].sort().join(" · ") || null,
        before: [...before].sort().join(" · ") || null,
        changeType: "dns",
        confidence: dnsComparisonWithheld ? "indicative" : "confirmed",
        description: dnsComparisonWithheld
          ? `${type} records could not be compared reliably because DNS collection was incomplete.`
          : `${type} records changed.`,
        entityId: type,
        entityName: `${type} records`,
        observedAt,
        state: dnsComparisonWithheld ? "comparison_withheld" : "changed",
      });
    }
  }
  return changes.slice(0, 200);
}

function strongestConfidence(
  technology: ReconResult["technologies"][number],
): "confirmed" | "strong" | "indicative" {
  if (technology.evidence.some((evidence) => evidence.confidence === "confirmed")) {
    return "confirmed";
  }
  if (technology.evidence.some((evidence) => evidence.confidence === "strong")) {
    return "strong";
  }
  return "indicative";
}

function technologyCoverageLimited(
  signals: string[],
  current: ReconResult,
): boolean {
  if (
    signals.some((signal) =>
      [
        "cookie",
        "embedded-resource",
        "error-page",
        "header",
        "inline-script",
        "js-bundle",
        "json-ld",
        "markup",
        "metadata",
        "script-src",
        "source-map",
        "waf",
      ].includes(signal),
    ) &&
    current.website?.status !== "scanned"
  ) {
    return true;
  }
  if (signals.includes("wayback") && warningMatches(current, /wayback|archive/i)) {
    return true;
  }
  if (signals.includes("ct") && warningMatches(current, /crt\.sh|certificate transparency|\bct\b/i)) {
    return true;
  }
  if (
    signals.includes("package-registry") &&
    warningMatches(current, /npm|pypi|maven|rubygems|package/i)
  ) {
    return true;
  }
  if (
    signals.some((signal) => ["asn", "whois"].includes(signal)) &&
    warningMatches(current, /rdap|asn|bgp|whois/i)
  ) {
    return true;
  }
  return false;
}

function subdomainCoverageLimited(
  source: ReconResult["publicIntelligence"]["subdomains"][number]["source"],
  current: ReconResult,
): boolean {
  switch (source) {
    case "ct":
      return warningMatches(current, /crt\.sh|certificate transparency|\bct\b/i);
    case "tls":
      return warningMatches(current, /certificate|ssl|tls/i);
    case "nsec":
      return warningMatches(current, /nsec|dns/i);
    case "dns-brute":
    case "service":
      return dnsCoverageLimited(current);
  }
}

function postureCoverageLimited(current: ReconResult): boolean {
  return (
    current.website?.status === "unavailable" ||
    warningMatches(current, /dns|certificate|ssl|tls|website|web scan/i)
  );
}

function dnsCoverageLimited(current: ReconResult): boolean {
  return warningMatches(current, /dns|resolver|doh|spf/i);
}

function warningMatches(current: ReconResult, sourcePattern: RegExp): boolean {
  return current.warnings.some(
    (warning) =>
      sourcePattern.test(warning) &&
      classifyWarning(warning).category === "collection",
  );
}
