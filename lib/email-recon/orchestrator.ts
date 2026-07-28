import type {
  EmailReconApiResponse,
  EmailReconResult,
  EmailReconStageId,
} from "./types";

const MAX_ORCHESTRATION_TRANSITIONS = 64;

type EmailReconOrchestratorOptions = {
  email: string;
  fetchStatus: (scanId: string) => Promise<EmailReconApiResponse>;
  onStage?: (stage: EmailReconStageId, progress: number) => void;
  pause?: (milliseconds: number) => Promise<void>;
  runStage: (
    email: string,
    scanId: string | undefined,
    stage: EmailReconStageId,
  ) => Promise<EmailReconApiResponse>;
};

export type EmailReconCompletion = {
  response: EmailReconApiResponse;
  result: EmailReconResult;
  scanId: string;
};

export async function orchestrateEmailRecon({
  email,
  fetchStatus,
  onStage,
  pause = defaultPause,
  runStage,
}: EmailReconOrchestratorOptions): Promise<EmailReconCompletion> {
  let response = await runStage(email, undefined, "email-foundation");
  const scanId = response.scanId;

  for (
    let transition = 0;
    transition < MAX_ORCHESTRATION_TRANSITIONS;
    transition += 1
  ) {
    const completed = completedLookup(response);
    if (completed) return completed;
    if (response.status === "failed") {
      throw new Error("The email lookup failed.");
    }

    if (response.readyStages.length === 0) {
      await pause(150);
      response = await fetchStatus(scanId);
      continue;
    }

    const readyStages = [...response.readyStages];
    for (const stage of readyStages) {
      onStage?.(stage, response.progress);
      try {
        response = await runStage(email, scanId, stage);
      } catch (stageError) {
        response = await recoverSavedStatus(scanId, fetchStatus, stageError);
      }

      const stageCompletion = completedLookup(response);
      if (stageCompletion) return stageCompletion;
      if (response.status === "failed") {
        throw new Error("The email lookup failed.");
      }
    }
  }

  throw new Error(
    "The email lookup did not finish within the bounded stage limit.",
  );
}

function completedLookup(
  response: EmailReconApiResponse,
): EmailReconCompletion | null {
  if (response.status !== "complete" || !response.result) return null;
  return {
    response,
    result: response.result,
    scanId: response.scanId,
  };
}

async function recoverSavedStatus(
  scanId: string,
  fetchStatus: (scanId: string) => Promise<EmailReconApiResponse>,
  stageError: unknown,
): Promise<EmailReconApiResponse> {
  try {
    return await fetchStatus(scanId);
  } catch {
    throw stageError;
  }
}

function defaultPause(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}
