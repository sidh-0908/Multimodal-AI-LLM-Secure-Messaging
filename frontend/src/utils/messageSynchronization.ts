export interface MessageSyncWork {
  delta: boolean;
  recent: boolean;
  reset: boolean;
  jobs: boolean;
  analysisIds: Set<number>;
}

export interface MessageSnapshotIdentity {
  chatId: number;
  version: number;
}

export function createMessageSyncWork(): MessageSyncWork {
  return { delta: false, recent: false, reset: false, jobs: false, analysisIds: new Set() };
}

export function hasMessageSyncWork(work: MessageSyncWork): boolean {
  return work.delta || work.recent || work.reset || work.jobs || work.analysisIds.size > 0;
}

/** Claim one batch; events arriving during its requests remain pending. */
export function takeMessageSyncWork(pending: MessageSyncWork): MessageSyncWork {
  const batch = { ...pending, analysisIds: new Set(pending.analysisIds) };
  pending.delta = false;
  pending.recent = false;
  pending.reset = false;
  pending.jobs = false;
  pending.analysisIds.clear();
  return batch;
}

/** Retry every unfinished operation without losing events received in flight. */
export function restoreMessageSyncWork(pending: MessageSyncWork, batch: MessageSyncWork): void {
  pending.delta ||= batch.delta;
  pending.recent ||= batch.recent;
  pending.reset ||= batch.reset;
  pending.jobs ||= batch.jobs;
  for (const messageId of batch.analysisIds) pending.analysisIds.add(messageId);
}

/** Clear/remove and navigation invalidate responses even when their fetch succeeds. */
export function canApplyMessageSnapshot(
  captured: MessageSnapshotIdentity,
  current: { chatId: number | null; version: number },
  aborted = false,
): boolean {
  return !aborted && captured.chatId === current.chatId && captured.version === current.version;
}
