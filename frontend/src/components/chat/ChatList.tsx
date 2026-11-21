import { useMemo, useState } from 'react';
import { Eraser, Eye, FileText, Filter, Image, MessageCircle, Plus, Search, Trash2, X } from 'lucide-react';
import Avatar from '@/components/ui/Avatar';
import { EmptyState, ErrorState } from '@/components/ui/SearchInput';
import { ActionMenu, WaveBackground } from '@/components/messaging/MessagingUI';
import { ATTACHMENT_LABELS, attachmentKind, filterConversations, messagingTimestamp } from '@/utils/messagingView';
import type { Chat } from '@/types';

interface ChatListProps {
  chats: Chat[];
  activeChatId?: number;
  onSelectChat: (chat: Chat) => void;
  onClearChat: (chat: Chat) => void;
  onDeleteChat: (chat: Chat) => void;
  onInspect?: (chat: Chat) => void;
  onNewChat?: () => void;
  loading?: boolean;
  busy?: boolean;
  error?: string;
  onRetry?: () => void;
  unknownCategory?: boolean;
}

export default function ChatList({ chats, activeChatId, onSelectChat, onClearChat, onDeleteChat, onInspect, onNewChat,
  loading, busy, error, onRetry, unknownCategory = false }: ChatListProps) {
  const [search, setSearch] = useState('');
  const [fileKind, setFileKind] = useState('all');
  const filtered = useMemo(() => filterConversations(chats, search, fileKind, unknownCategory), [chats, search, fileKind, unknownCategory]);
  return <div className={`conversation-directory${unknownCategory ? ' unknown-directory' : ''}`}>
    <div className="conversation-toolbar">
      <label className="messaging-search"><Search aria-hidden="true" /><input type="search" aria-label={unknownCategory ? 'Search unknown senders or messages' : 'Search conversations'}
        placeholder={unknownCategory ? 'Search unknown senders or messages…' : 'Search conversations…'} value={search} onChange={(event) => setSearch(event.target.value)} />
        {search && <button type="button" aria-label="Clear conversation search" onClick={() => setSearch('')}><X /></button>}</label>
      {unknownCategory ? <label className="unknown-file-filter"><Filter aria-hidden="true" /><select className="messaging-control" aria-label="Filter unknown files" value={fileKind} onChange={(event) => setFileKind(event.target.value)}>
        <option value="all">All Files</option><option value="pdf">PDF</option><option value="image">Images</option><option value="document">Documents</option><option value="text">Text files</option><option value="file">Other files</option><option value="message">Messages</option>
      </select></label> : <button type="button" className="messaging-neon-button conversation-new" onClick={onNewChat} aria-label="New conversation" title="Start a conversation"><Plus /></button>}
    </div>
    {error && <div className="conversation-error"><ErrorState compact message={error} onRetry={onRetry} isRetrying={loading} /></div>}
    <div className="conversation-rows" aria-label={unknownCategory ? 'Unknown sender conversations' : 'Conversations'} aria-busy={loading}>
      {loading ? <div className="conversation-skeletons" role="status" aria-label="Loading conversations">{[1, 2, 3, 4].map((key) => <div key={key} className="conversation-skeleton"><i /><span><b /><b /></span></div>)}</div>
        : !filtered.length ? !error && <EmptyState icon={<MessageCircle className="w-10 h-10" />} title={search || fileKind !== 'all' ? 'No matching conversations' : unknownCategory ? 'No unknown senders' : 'No conversations yet'}
          description={search || fileKind !== 'all' ? 'Try a different search or file type.' : unknownCategory ? 'Incoming messages from people outside your contacts will appear here.' : 'Start a conversation with one of your contacts.'} />
        : filtered.map((chat) => {
          const name = unknownCategory ? `Unknown sender · ID: ${chat.participant_id}` : chat.participant_name || chat.participant_username || `User ${chat.participant_id}`;
          const incoming = chat.latest_incoming;
          const kind = attachmentKind(incoming?.attachment_name, incoming?.attachment_type);
          const preview = unknownCategory ? incoming?.attachment_name || incoming?.message_text || 'No visible incoming messages' : chat.last_message || 'Start a conversation';
          const unread = chat.unread_count ?? 0;
          const selected = activeChatId === chat.chat_id;
          const FileIcon = kind === 'image' ? Image : FileText;
          const actions = [
            { label: 'Clear my history', icon: Eraser, onSelect: () => onClearChat(chat), danger: true },
            { label: 'Remove conversation', icon: Trash2, onSelect: () => onDeleteChat(chat), danger: true },
          ];
          return <article key={chat.chat_id} className={`conversation-row${selected ? ' is-selected' : ''}${unread ? ' is-unread' : ''}${unknownCategory ? ` unknown-sender-card unknown-kind-${kind}` : ''}`} data-chat-id={chat.chat_id}>
            {unknownCategory && <WaveBackground variant={kind === 'pdf' ? 'red' : kind === 'image' ? 'violet' : 'blue'} />}
            <button type="button" className="conversation-select" disabled={busy} onClick={() => onSelectChat(chat)} aria-current={selected ? 'true' : undefined} aria-label={`Open ${name}`}>
              <Avatar className="messaging-avatar" name={unknownCategory ? 'Unknown Sender' : name} id={String(chat.participant_id)} />
              <span className="conversation-info"><span className="conversation-title">{name}</span><span className="conversation-preview" title={preview}>{preview}</span>
                {unknownCategory && <><time className="unknown-card-time" dateTime={incoming?.sent_at ?? undefined}>{messagingTimestamp(incoming?.sent_at, true)}{incoming?.preview_truncated && !incoming.attachment_name ? ' · Open for full message' : ''}</time><span className="unknown-badges"><span className={`file-kind-badge file-kind-${kind}`}><FileIcon />{ATTACHMENT_LABELS[kind]}</span><span className="unknown-trust-badge">Unknown Sender</span></span></>}
              </span>
              {!unknownCategory && <span className="conversation-trailing"><time dateTime={chat.last_message_time}>{messagingTimestamp(chat.last_message_time)}</time>{unread > 0 && <span className="conversation-unread" aria-label={`${unread} unread messages`}>{unread}</span>}</span>}
            </button>
            <div className="conversation-actions">
              {unknownCategory && onInspect && <button type="button" className="messaging-icon-button" aria-label={`Inspect latest received item from ${chat.participant_id}`} disabled={busy || !incoming} onClick={() => onInspect(chat)}><Eye /></button>}
              <ActionMenu label={`Conversation actions for ${name}`} disabled={busy} items={actions} />
            </div>
          </article>;
        })}
    </div>
  </div>;
}
