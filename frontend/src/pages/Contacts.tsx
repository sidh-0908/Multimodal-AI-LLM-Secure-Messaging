import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { ChevronDown, LoaderCircle, MessageSquare, RefreshCw, Search, ShieldCheck, Trash2, UserPlus, Users, X } from 'lucide-react';
import Avatar from '@/components/ui/Avatar';
import Button from '@/components/ui/Button';
import Modal from '@/components/ui/Modal';
import { EmptyState } from '@/components/ui/SearchInput';
import { ActionMenu, SectionHeader, WaveBackground } from '@/components/messaging/MessagingUI';
import { useAuth } from '@/context/AuthContext';
import { useToast } from '@/context/ToastContext';
import { chatService, contactService } from '@/services';
import { redactDiagnosticText } from '@/utils/diagnostics';
import type { Contact } from '@/types';
import '@/contacts.css';

type ContactSnapshot = { session: string | null; records: Contact[]; loaded: boolean };
type ContactSort = 'recent' | 'name' | 'id';
const contactName = (contact: Contact) => contact.name || contact.username || `User ${contact.user_id}`;
const describeFailure = (failure: unknown, fallback: string) => redactDiagnosticText(failure instanceof Error && failure.message ? failure.message : fallback);

export default function Contacts() {
  const { user, token } = useAuth();
  const { addToast } = useToast();
  const navigate = useNavigate();
  const userId = user?.user_id;
  const [snapshot, setSnapshot] = useState<ContactSnapshot>(() => {
    const cached = userId ? contactService.getCachedContacts(userId) : undefined;
    return { session: token, records: cached ?? [], loaded: cached !== undefined };
  });
  const [loading, setLoading] = useState(!snapshot.loaded);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState<ContactSort>('recent');
  const [newContactId, setNewContactId] = useState('');
  const [addError, setAddError] = useState('');
  const [operation, setOperation] = useState<string | null>(null);
  const [removeContact, setRemoveContact] = useState<Contact | null>(null);
  const [removeError, setRemoveError] = useState('');
  const mounted = useRef(false);
  const currentToken = useRef(token);
  const snapshotRef = useRef(snapshot);
  const readController = useRef<AbortController | null>(null);
  const operationRef = useRef<symbol | null>(null);
  currentToken.current = token;
  snapshotRef.current = snapshot;
  const contacts = useMemo(() => snapshot.session === token ? snapshot.records : [], [snapshot, token]);
  const loaded = snapshot.session === token && snapshot.loaded;
  const busy = operation !== null;

  const loadContacts = useCallback(async (force = false) => {
    if (!userId || !token || readController.current) return;
    const controller = new AbortController();
    readController.current = controller;
    const previouslyLoaded = snapshotRef.current.session === token && snapshotRef.current.loaded;
    setLoading(!previouslyLoaded); setRefreshing(previouslyLoaded); setError('');
    try {
      const records = await contactService.getContacts(userId, { signal: controller.signal, force });
      if (!controller.signal.aborted && currentToken.current === token && mounted.current) setSnapshot({ session: token, records, loaded: true });
    } catch (failure) {
      if (!controller.signal.aborted && currentToken.current === token && mounted.current) setError(describeFailure(failure, 'Your contacts could not be loaded. Check your connection and retry.'));
    } finally {
      if (readController.current === controller) readController.current = null;
      if (!controller.signal.aborted && currentToken.current === token && mounted.current) { setLoading(false); setRefreshing(false); }
    }
  }, [userId, token]);

  useEffect(() => {
    mounted.current = true;
    operationRef.current = null;
    setOperation(null); setRemoveContact(null); setRemoveError(''); setAddError(''); setNewContactId(''); setSearch('');
    void loadContacts();
    const refreshOnVisible = () => { if (document.visibilityState === 'visible' && !operationRef.current) void loadContacts(); };
    const onContactsChanged = () => {
      if (operationRef.current) return;
      readController.current?.abort(); readController.current = null;
      void loadContacts(true);
    };
    document.addEventListener('visibilitychange', refreshOnVisible);
    window.addEventListener('securechat:contacts-changed', onContactsChanged);
    return () => {
      mounted.current = false;
      readController.current?.abort(); readController.current = null;
      document.removeEventListener('visibilitychange', refreshOnVisible);
      window.removeEventListener('securechat:contacts-changed', onContactsChanged);
    };
  }, [loadContacts]);

  const beginOperation = (label: string) => {
    if (operationRef.current) return null;
    const identity = Symbol(label);
    operationRef.current = identity; setOperation(label);
    // A pre-mutation list response cannot overwrite a confirmed change.
    readController.current?.abort(); readController.current = null;
    setLoading(false); setRefreshing(false);
    return identity;
  };
  const isCurrent = (identity: symbol) => mounted.current && currentToken.current === token && operationRef.current === identity;
  const finishOperation = (identity: symbol) => { if (isCurrent(identity)) { operationRef.current = null; setOperation(null); } };

  const handleAdd = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!userId || !token || operationRef.current) return;
    const rawId = newContactId.trim();
    const contactId = Number(rawId);
    if (!/^[1-9]\d*$/.test(rawId) || !Number.isSafeInteger(contactId)) { setAddError('Enter a valid numeric user ID, such as 101.'); return; }
    if (contactId === userId) { setAddError('You cannot add yourself as a contact.'); return; }
    if (contacts.some((contact) => contact.user_id === contactId)) { setAddError('This user is already in your contacts.'); return; }
    const identity = beginOperation('add');
    if (!identity) return;
    setAddError('');
    try {
      await contactService.addContact(userId, contactId);
      if (!isCurrent(identity)) return;
      setNewContactId(''); addToast('success', 'Contact added.');
      window.dispatchEvent(new Event('securechat:contacts-changed'));
      await loadContacts();
    } catch (failure) {
      if (isCurrent(identity)) setAddError(describeFailure(failure, 'The contact could not be added. Retry the request.'));
    } finally { finishOperation(identity); }
  };

  const handleOpenChat = async (contact: Contact) => {
    if (!userId || !token) return;
    const identity = beginOperation(`chat:${contact.user_id}`);
    if (!identity) return;
    try {
      const chat = await chatService.createChat(userId, contact.user_id);
      if (!isCurrent(identity)) return;
      if (!Number.isSafeInteger(chat.chat_id) || chat.chat_id <= 0) throw new Error('The server returned an invalid conversation ID.');
      navigate(`/chats/${chat.chat_id}`);
    } catch (failure) {
      if (isCurrent(identity)) addToast('error', describeFailure(failure, 'The conversation could not be opened.'));
    } finally { finishOperation(identity); }
  };

  const confirmRemove = async () => {
    if (!removeContact || !userId || !token) return;
    const target = removeContact;
    const identity = beginOperation('remove');
    if (!identity) return;
    setRemoveError('');
    try {
      await contactService.removeContact(userId, target.user_id);
      if (!isCurrent(identity)) return;
      setSnapshot((previous) => ({ ...previous, records: previous.records.filter((contact) => contact.user_id !== target.user_id) }));
      setRemoveContact(null); addToast('success', 'Contact removed.');
      window.dispatchEvent(new Event('securechat:contacts-changed'));
      await loadContacts();
    } catch (failure) {
      if (isCurrent(identity)) setRemoveError(describeFailure(failure, 'The contact could not be removed. Retry the request.'));
    } finally { finishOperation(identity); }
  };

  const filteredContacts = useMemo(() => {
    const query = search.trim().toLocaleLowerCase();
    return contacts.filter((contact) => !query || `${contact.user_id} ${contact.name || ''} ${contact.username || ''}`.toLocaleLowerCase().includes(query))
      .sort((left, right) => sort === 'id' ? left.user_id - right.user_id : sort === 'recent'
        ? (right.saved_at || '').localeCompare(left.saved_at || '') || right.user_id - left.user_id
        : contactName(left).localeCompare(contactName(right), undefined, { sensitivity: 'base' }) || left.user_id - right.user_id);
  }, [contacts, search, sort]);

  return <div className="messaging-page contacts-page">
    <SectionHeader icon={Users} title="Contacts" subtitle="Manage your saved contacts" count={loaded ? contacts.length : undefined}
      actions={<button type="button" className="messaging-icon-button" aria-label="Refresh contacts" title="Refresh contacts" disabled={busy || loading || refreshing} onClick={() => void loadContacts(true)}><RefreshCw className={refreshing ? 'contacts-spinning' : ''} /></button>} />
    <form className="messaging-panel contacts-add-panel" onSubmit={(event) => void handleAdd(event)} noValidate>
      <label htmlFor="contact-user-id">User ID</label>
      <div className="contacts-add-fields"><input id="contact-user-id" className="messaging-control" type="text" inputMode="numeric" autoComplete="off" placeholder="Enter user ID (e.g. 101)" value={newContactId}
        disabled={busy} aria-invalid={Boolean(addError)} aria-describedby={addError ? 'contact-add-error' : 'contact-id-help'} onChange={(event) => { setNewContactId(event.target.value); setAddError(''); }} />
        <button type="submit" className="messaging-neon-button" disabled={busy || !newContactId.trim()}>{operation === 'add' ? <LoaderCircle className="contacts-spinning" /> : <UserPlus />}<span>{operation === 'add' ? 'Adding…' : 'Add Contact'}</span></button></div>
      <p id="contact-id-help" className="contacts-field-help">Add someone using their SecureChat numeric user ID.</p>
      {addError && <p id="contact-add-error" role="alert" className="contacts-inline-error">{addError}</p>}
    </form>
    <div className="contacts-toolbar"><div className="messaging-search contacts-search"><Search aria-hidden="true" /><input type="search" aria-label="Search contacts" placeholder="Search contacts by name, ID, or username…" value={search} onChange={(event) => setSearch(event.target.value)} />{search && <button type="button" aria-label="Clear contact search" onClick={() => setSearch('')}><X /></button>}</div>
      <div className="contacts-sort"><select className="messaging-control" aria-label="Sort contacts" value={sort} onChange={(event) => setSort(event.target.value as ContactSort)}><option value="recent">Sort: Recent</option><option value="name">Sort: Name A–Z</option><option value="id">Sort: User ID</option></select><ChevronDown aria-hidden="true" /></div></div>
    <div className="contacts-list-status" role="status" aria-live="polite">{refreshing ? 'Refreshing contacts…' : loading ? 'Loading saved contacts…' : loaded ? `${filteredContacts.length} of ${contacts.length} contacts` : 'Contact list unavailable'}</div>
    {error && <div className="contacts-error" role="alert"><div><strong>Contacts could not be refreshed</strong><p>{error}</p>{loaded && <p>Your last loaded contacts remain available.</p>}</div><button type="button" className="messaging-neon-button" disabled={busy || loading || refreshing} onClick={() => void loadContacts(true)}>Retry</button></div>}
    {loading && !loaded ? <div className="contacts-list" aria-label="Loading contacts" aria-busy="true">{[0, 1, 2, 3].map((index) => <div className="contact-card contacts-skeleton" key={index}><span /><div><i /><i /></div></div>)}</div>
      : filteredContacts.length ? <div className="contacts-list" aria-label="Saved contacts">{filteredContacts.map((contact) => {
        const displayName = contactName(contact);
        return <article key={contact.user_id} className={`contact-card contact-accent-${contact.user_id % 5}`} data-contact-id={contact.user_id}>
          <WaveBackground className="contact-card-wave" variant={contact.user_id % 3 === 0 ? 'violet' : 'blue'} />
          <Avatar name={displayName} id={String(contact.user_id)} size="lg" className="contact-avatar" />
          <div className="contact-card-copy"><h2 title={displayName}>{displayName}</h2><p className="contact-card-identity" title={`ID: ${contact.user_id}${contact.username ? ` · @${contact.username}` : ''}`}>ID: {contact.user_id}{contact.username && <span> · @{contact.username}</span>}</p><p className="contact-card-saved"><ShieldCheck aria-hidden="true" />Saved contact</p></div>
          <div className="contact-card-actions"><button type="button" className="messaging-icon-button contact-message-button" disabled={busy} title={`Open chat with ${displayName}`} aria-label={`Open chat with ${displayName}`} onClick={() => void handleOpenChat(contact)}>{operation === `chat:${contact.user_id}` ? <LoaderCircle className="contacts-spinning" /> : <MessageSquare />}</button>
            <ActionMenu label={`Actions for ${displayName}`} disabled={busy} items={[
              { label: 'Open conversation', icon: MessageSquare, onSelect: () => void handleOpenChat(contact) },
              { label: 'Remove contact', icon: Trash2, danger: true, onSelect: () => { setRemoveError(''); setRemoveContact(contact); } },
            ]} /></div>
        </article>;
      })}</div>
        : !error && <div className="messaging-panel contacts-empty"><EmptyState icon={<Users className="h-10 w-10" />} title={search.trim() ? 'No contacts match your search' : 'No contacts yet'} description={search.trim() ? 'Try a different name, user ID, or username.' : 'Add a contact above to start a conversation.'}
          action={search.trim() ? <button type="button" className="messaging-neon-button" onClick={() => setSearch('')}>Clear search</button> : undefined} /></div>}
    <Modal open={Boolean(removeContact)} onClose={() => { if (!operationRef.current) setRemoveContact(null); }} title="Remove contact" size="sm"
      footer={<div className="flex justify-end gap-2"><Button variant="secondary" disabled={busy} onClick={() => setRemoveContact(null)}>Cancel</Button><Button variant="danger" loading={operation === 'remove'} disabled={busy && operation !== 'remove'} onClick={() => void confirmRemove()}>Remove contact</Button></div>}>
      <p className="text-sm leading-6 text-slate-300">Remove <strong>{removeContact ? contactName(removeContact) : ''}</strong> from your saved contacts? Their future messages will follow your unknown-sender protection settings. Your shared chat history stays available.</p>
      {removeError && <p className="contacts-inline-error" role="alert">{removeError}</p>}
    </Modal>
  </div>;
}
