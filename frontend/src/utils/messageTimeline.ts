import type { Message } from '@/types';

/** Merge a bounded page without discarding older pages or concurrent sends. */
export function mergeMessagePage(current: Message[], received: Message[]): Message[] {
  const byId = new Map(current.map((message) => [message.message_id, message]));
  let changed = false;
  for (const message of received) {
    const existing = byId.get(message.message_id);
    const next = { ...existing, ...message };
    if (existing?.analysis?.analysis_id !== undefined && message.analysis?.analysis_id !== undefined
      && existing.analysis.analysis_id > message.analysis.analysis_id) next.analysis = existing.analysis;
    if (!existing || JSON.stringify(existing) !== JSON.stringify(next)) {
      byId.set(message.message_id, next);
      changed = true;
    }
  }
  if (!changed) return current;
  return [...byId.values()].sort((a, b) => {
    const left = a.sent_at || a.timestamp || '';
    const right = b.sent_at || b.timestamp || '';
    return left.localeCompare(right) || a.message_id - b.message_id;
  });
}
