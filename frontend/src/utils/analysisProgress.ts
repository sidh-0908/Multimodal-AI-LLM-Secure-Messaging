import type { AnalysisProgressSnapshot, AnalysisProgressStage } from '@/types';

const stageStatuses = new Set([
  'pending',
  'running',
  'waiting',
  'completed',
  'warning',
  'failed',
  'skipped',
  'unavailable',
]);

const displayStages = [
  { id: 'url_detection', label: 'Checking message URLs' },
  { id: 'file_inspection', label: 'Identifying file type and extracting text safely' },
  { id: 'evidence_extraction', label: 'Extracting security evidence' },
  { id: 'cross_verification', label: 'Cross-checking evidence' },
  { id: 'local_llm_analysis', label: '' },
  { id: 'consistency_validation', label: 'Validating the analysis' },
  { id: 'report_persistence', label: 'Saving security report' },
] as const;

function getLocalModelName(stage: AnalysisProgressStage | undefined): string {
  const label = stage?.label ?? '';
  const model = label.match(/\(([^()]+)\)\s*$/)?.[1];
  return model?.trim() || 'qwen3:4b';
}

export function normalizeAnalysisProgressStages(
  stages: readonly AnalysisProgressStage[],
): AnalysisProgressStage[] {
  const stagesById = new Map(stages.map((stage) => [stage.id, stage]));
  const modelName = getLocalModelName(stagesById.get('local_llm_analysis'));

  return displayStages.map(({ id, label }) => {
    const stage = stagesById.get(id);
    const status = stage && stageStatuses.has(stage.status)
      ? stage.status
      : 'unavailable';

    return {
      id,
      label: id === 'local_llm_analysis'
        ? `Running local LLM analysis (${modelName})`
        : label,
      ...(typeof stage?.detail === 'string' ? { detail: stage.detail } : {}),
      status,
    };
  });
}

/** Derive progress from backend stages; a successful job may omit non-applicable skipped work. */
export function calculateAnalysisProgress(
  stages: readonly AnalysisProgressStage[],
  jobStatus: string,
) {
  const reliable = stages.length > 0 && stages.every((stage) =>
    stageStatuses.has(stage.status) && stage.status !== 'unavailable',
  );
  const completed = stages.filter((stage) => stage.status === 'completed').length;
  const total = stages.length;
  const requiredStages = stages.filter((stage) => stage.status !== 'skipped');
  const allRequiredCompleted = total > 0 && requiredStages.length > 0 &&
    requiredStages.every((stage) => stage.status === 'completed');
  const rawPercent = total > 0 ? Math.floor((completed * 100 / total) + 0.5) : null;
  const percent = rawPercent === null
    ? null
    : jobStatus === 'completed' && allRequiredCompleted
    ? 100
    : Math.min(rawPercent, 99);

  return { reliable, completed, total, percent };
}

type MessageProgressEligibility = {
  message_id: number;
  sender_id: number;
  sender_status?: string;
  is_own?: boolean;
};

export function shouldPollAnalysisJobs(
  snapshot: AnalysisProgressSnapshot | null,
  chatId: number,
  messages: readonly MessageProgressEligibility[],
  lastCheckedMessageId: number,
  userId?: number,
  verificationFailed = false,
): boolean {
  if (verificationFailed) return true;
  if (snapshot?.chat_id === chatId) {
    if (snapshot.jobs.some((job) => job.status === 'queued' || job.status === 'running')) {
      return true;
    }
    if (snapshot.status === 'running' && snapshot.waiting_message_id != null) {
      return true;
    }
  }

  return messages.some((message) =>
    message.message_id > lastCheckedMessageId &&
    message.sender_status === 'unknown_sender' &&
    message.sender_id !== userId &&
    !message.is_own,
  );
}
