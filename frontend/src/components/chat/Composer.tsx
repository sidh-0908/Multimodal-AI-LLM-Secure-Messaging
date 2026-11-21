import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from 'react';
import { LoaderCircle, Paperclip, Send, Smile, X } from 'lucide-react';
import { applicationService } from '@/services/applicationService';
import { attachmentValidationError } from '@/utils/attachmentValidation';

interface ComposerProps {
  onSend: (text: string) => Promise<boolean>;
  onAttach: (file: File) => Promise<boolean>;
  disabled?: boolean;
  uploading?: boolean;
  sending?: boolean;
  attachmentName?: string;
  placeholder?: string;
  disabledPlaceholder?: string;
}

export default function Composer({ onSend, onAttach, disabled = false, uploading = false, sending = false, attachmentName, placeholder = 'Type a message…', disabledPlaceholder = 'This conversation is unavailable' }: ComposerProps) {
  const [text, setText] = useState('');
  const [emojiOpen, setEmojiOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [sendError, setSendError] = useState('');
  const pendingRef = useRef(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const emojiRef = useRef<HTMLDivElement>(null);
  const emojiTrigger = useRef<HTMLButtonElement>(null);
  const uploadPolicyController = useRef<AbortController | null>(null);
  const busy = disabled || uploading || sending || pending;

  useEffect(() => () => uploadPolicyController.current?.abort(), []);

  useLayoutEffect(() => {
    const input = inputRef.current;
    if (!input) return;
    input.style.height = '0px';
    input.style.height = `${Math.min(120, Math.max(42, input.scrollHeight))}px`;
  }, [text]);

  useEffect(() => {
    if (!emojiOpen) return;
    const close = (event: PointerEvent) => {
      if (event.target instanceof Node && !emojiRef.current?.contains(event.target)) setEmojiOpen(false);
    };
    document.addEventListener('pointerdown', close);
    return () => document.removeEventListener('pointerdown', close);
  }, [emojiOpen]);

  const handleSend = async () => {
    const trimmed = text.trim();
    if (!trimmed || busy || pendingRef.current) return;
    pendingRef.current = true; setPending(true); setSendError(''); setEmojiOpen(false);
    try {
      if (await onSend(trimmed)) setText('');
      else setSendError('Message was not sent. Your draft is ready to retry.');
    } catch {
      setSendError('Message was not sent. Your draft is ready to retry.');
    } finally {
      pendingRef.current = false; setPending(false);
      window.requestAnimationFrame(() => inputRef.current?.focus());
    }
  };
  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault(); void handleSend();
    }
  };
  const attach = async (file: File) => {
    if (busy || pendingRef.current) return;
    pendingRef.current = true; setPending(true); setSendError(''); setEmojiOpen(false);
    const controller = new AbortController();
    uploadPolicyController.current = controller;
    try {
      const configuration = await applicationService.getInfo({ signal: controller.signal });
      if (controller.signal.aborted) return;
      const validationError = attachmentValidationError(file, configuration.max_upload_bytes);
      if (validationError) { setSendError(validationError); return; }
      if (!await onAttach(file)) setSendError('Attachment was not sent. Choose the file again to retry.');
    }
    catch (error) { if (!controller.signal.aborted) setSendError(error instanceof Error ? error.message : 'Attachment was not sent. Choose the file again to retry.'); }
    finally { if (uploadPolicyController.current === controller) uploadPolicyController.current = null; pendingRef.current = false; setPending(false); }
  };
  return <div className="message-composer">
    {(uploading || sending) && <p className="composer-progress" role="status"><LoaderCircle className="animate-spin motion-reduce:animate-none" />{uploading ? `Uploading and sending ${attachmentName || 'attachment'}…` : 'Sending message…'}</p>}
    {sendError && <p className="composer-error" role="alert">{sendError}<button type="button" aria-label="Dismiss send error" onClick={() => setSendError('')}><X /></button></p>}
    <div className="composer-input-wrap">
      <button type="button" className="composer-attach" aria-label="Attach file" title="Attach file" disabled={busy} onClick={() => fileInputRef.current?.click()}><Paperclip /></button>
      <textarea ref={inputRef} aria-label="Message" value={text} onChange={(event) => { setText(event.target.value); setSendError(''); }} onKeyDown={handleKeyDown}
        disabled={busy} placeholder={disabled ? disabledPlaceholder : placeholder} rows={1} />
      <div className="composer-emoji" ref={emojiRef}>
        <button ref={emojiTrigger} type="button" aria-label="Add emoji" aria-expanded={emojiOpen} aria-controls={emojiOpen ? 'composer-emoji-picker' : undefined} disabled={busy} onClick={() => setEmojiOpen((value) => !value)}><Smile /></button>
        {emojiOpen && <div id="composer-emoji-picker" className="composer-emoji-picker" role="group" aria-label="Choose emoji" onKeyDown={(event) => { if (event.key === 'Escape') { setEmojiOpen(false); emojiTrigger.current?.focus(); } }}>
          {['😀', '😊', '👍', '🎉', '❤️', '👋', '✅', '🙏'].map((emoji) => <button key={emoji} type="button" aria-label={`Insert ${emoji}`} onClick={() => {
            const start = inputRef.current?.selectionStart ?? text.length;
            const end = inputRef.current?.selectionEnd ?? start;
            setText((value) => value.slice(0, start) + emoji + value.slice(end)); setEmojiOpen(false);
            window.requestAnimationFrame(() => { inputRef.current?.focus(); inputRef.current?.setSelectionRange(start + emoji.length, start + emoji.length); });
          }}>{emoji}</button>)}
        </div>}
      </div>
    </div>
    <button type="button" className="messaging-neon-button composer-send" aria-label="Send message" title="Send message" disabled={busy || !text.trim()} onClick={() => void handleSend()}>{sending ? <LoaderCircle className="animate-spin motion-reduce:animate-none" /> : <Send />}</button>
    <input ref={fileInputRef} type="file" aria-label="Choose attachment" hidden onChange={(event) => { const file = event.target.files?.[0]; event.target.value = ''; if (file) void attach(file); }} />
  </div>;
}
