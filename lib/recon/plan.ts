import {
  DNS_BRUTE_STAGE_IDS,
  RECON_STAGE_IDS,
  type ReconStageId,
} from "./types";

const FOUNDATION_DEPENDENCY = ["foundation"] as const;
const ADDRESS_DISCOVERY_STAGES: readonly ReconStageId[] = [
  "foundation",
  "ct",
  ...DNS_BRUTE_STAGE_IDS,
];
const PRE_CVE_STAGES = stagesBefore("cve");
const PRE_LEARNING_STAGES = stagesBefore("learning");
const PRE_HISTORY_STAGES = stagesBefore("passive-dns");

export function dependenciesForStage(
  stage: ReconStageId,
): readonly ReconStageId[] {
  if (stage === "foundation") return [];
  if (stage === "asn") return ADDRESS_DISCOVERY_STAGES;
  if (stage === "spider-render") {
    return ["foundation", "website"];
  }
  if (stage === "paths-1" || stage === "paths-2" || stage === "js-analysis") {
    return ["foundation", "spider-render", "web-deep"];
  }
  if (stage === "api-schema") {
    return [
      "foundation",
      "spider-render",
      "web-deep",
      "paths-1",
      "paths-2",
      "js-analysis",
    ];
  }
  if (stage === "cve") return PRE_CVE_STAGES;
  if (stage === "learning") return PRE_LEARNING_STAGES;
  if (stage === "passive-dns") return PRE_HISTORY_STAGES;
  if (stage === "web-deep") return ["foundation", "spider-render"];
  return FOUNDATION_DEPENDENCY;
}

export function readyReconStages(
  completedStages: readonly ReconStageId[],
): ReconStageId[] {
  const completed = new Set(completedStages);
  return RECON_STAGE_IDS.filter(
    (stage) =>
      !completed.has(stage) &&
      dependenciesForStage(stage).every((dependency) =>
        completed.has(dependency),
      ),
  );
}

export function reconProgress(
  completedStages: readonly ReconStageId[],
): number {
  return Math.round(
    (completedStages.length / RECON_STAGE_IDS.length) * 100,
  );
}

function stagesBefore(stage: ReconStageId): readonly ReconStageId[] {
  return RECON_STAGE_IDS.slice(0, RECON_STAGE_IDS.indexOf(stage));
}
