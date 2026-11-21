import type { Chat, Message } from '@/types';

export type AttachmentKind = 'pdf' | 'image' | 'document' | 'text' | 'file' | 'message';

export function attachmentKind(filename?: string | null, mime?: string | null): AttachmentKind {
  if (!filename && !mime) return 'message';
  const type = (mime ?? '').toLowerCase();
  const ext = (filename ?? '').split('.').pop()?.toLowerCase() ?? '';
  if (type === 'application/pdf' || ext === 'pdf') return 'pdf';
  if (type.startsWith('image/') || /^(png|jpe?g|gif|webp|bmp|tiff?|svg|ico|avif)$/.test(ext)) return 'image';
  if (/^(docx?|odt|rtf|pptx?|xlsx?|ods|odp)$/.test(ext) || /word|office|opendocument|rtf/.test(type)) return 'document';
  if (type.startsWith('text/') || /^(txt|md|csv|log|json|xml)$/.test(ext)) return 'text';
  return 'file';
}

export const ATTACHMENT_LABELS: Record<AttachmentKind, string> = {
  pdf: 'PDF', image: 'Image', document: 'Document', text: 'Text', file: 'File', message: 'Message',
};

export function filterConversations(chats: Chat[], query: string, fileKind = 'all', unknown = false): Chat[] {
  const search = query.trim().toLocaleLowerCase();
  return chats.filter((chat) => {
    const incoming = chat.latest_incoming;
    const kind = attachmentKind(incoming?.attachment_name, incoming?.attachment_type);
    const fields = unknown
      ? [chat.participant_id, incoming?.message_text, incoming?.attachment_name, 'unknown sender']
      : [chat.participant_id, chat.participant_name, chat.participant_username, chat.last_message];
    return (fileKind === 'all' || kind === fileKind) && (!search || fields.some((field) => String(field ?? '').toLocaleLowerCase().includes(search)));
  });
}

/** Message timestamps without an offset are stored by this API in IST. */
export function messagingTimestamp(value?: string | null, full = false): string {
  if (!value) return '';
  const normalized = value.trim().replace(' ', 'T');
  const date = new Date(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized) ? normalized : `${normalized}+05:30`);
  if (!Number.isFinite(date.getTime())) return '';
  return new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata',
    ...(full ? { day: '2-digit', month: 'short' } as const : {}), hour: '2-digit', minute: '2-digit', hour12: true }).format(date);
}

export function messageSearchIds(messages: Message[], query: string): number[] {
  const search = query.trim().toLocaleLowerCase();
  if (!search) return [];
  return messages.filter((message) => [message.content, message.message_text, message.attachment?.file_name]
    .some((value) => value?.toLocaleLowerCase().includes(search))).map((message) => message.message_id);
}
