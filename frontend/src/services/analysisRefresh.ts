import type { AnalysisProgressSnapshot, Message } from '@/types';

/** Ignore elapsed-time changes: they do not mean a processing stage advanced. */
export function analysisProgressFingerprint(snapshot: AnalysisProgressSnapshot): string {
  return JSON.stringify([
    snapshot.status,
    snapshot.waiting_message_id,
    snapshot.jobs.map((job) => [
      job.job_id,
      job.status,
      job.current_stage_id,
      job.stages.map((stage) => [stage.id, stage.status, stage.detail]),
      job.error,
    ]),
  ]);
}

export function analysisJobPollDelay(unchangedPolls: number, failures = 0): number {
  if (failures > 0) return Math.min(3_000 * 2 ** Math.min(failures - 1, 4), 30_000);
  return Math.min(1_000 * 1.6 ** Math.min(unchangedPolls, 5), 8_000);
}

/** Database snapshots may remove an expired/deleted analysis; do not cache it forever. */
export function mergeConversationMessages(
  current: Message[],
  received: Message[],
  preserveAnalysis = false,
  messageIdsAtRequest: ReadonlySet<number> = new Set(current.map((message) => message.message_id)),
): Message[] {
  const currentById = new Map(current.map((message) => [message.message_id, message] as const));
  const receivedIds = new Set(received.map((message) => message.message_id));
  const merged = received.map((message) => {
    const existing = currentById.get(message.message_id);
    const existingId = existing?.analysis?.analysis_id;
    const receivedId = message.analysis?.analysis_id;
    const olderAnalysis = existingId !== undefined && receivedId !== undefined && receivedId < existingId;
    return {
      ...existing,
      ...message,
      sender_status: message.sender_status ?? existing?.sender_status,
      analysis: message.sender_status === 'saved_contact'
        ? undefined
        : (preserveAnalysis || olderAnalysis) && existing
          ? existing.analysis
          : message.analysis,
    };
  });
  // A message sent after this server snapshot started can already be in local state.
  const pending = current.filter((message) =>
    !receivedIds.has(message.message_id) && !messageIdsAtRequest.has(message.message_id),
  );
  const next = [...merged, ...pending];
  return JSON.stringify(current) === JSON.stringify(next) ? current : next;
}
