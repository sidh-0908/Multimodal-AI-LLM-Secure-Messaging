import type { Chat } from '@/types';

/** Keep one visible conversation for each unknown sender identity. */
export function selectUnknownSenderChats(chats: Chat[]): Chat[] {
  const seenParticipantIds = new Set<number>();

  return chats.filter((chat) => {
    if (chat.classification !== 'unknown_sender') return false;
    if (typeof chat.participant_id !== 'number') return false;
    if (seenParticipantIds.has(chat.participant_id)) return false;
    seenParticipantIds.add(chat.participant_id);
    return true;
  });
}
