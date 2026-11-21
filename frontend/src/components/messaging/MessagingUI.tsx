import { useCallback, useEffect, useId, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { MoreVertical, type LucideIcon } from 'lucide-react';
import '@/messaging.css';

export function WaveBackground({ className = '', variant = 'blue' }: { className?: string; variant?: 'blue' | 'violet' | 'cyan' | 'red' }) {
  const gradient = useId().replace(/:/g, '');
  return <svg className={`messaging-wave messaging-wave-${variant} ${className}`} viewBox="0 0 960 240" preserveAspectRatio="none" fill="none" aria-hidden="true" focusable="false">
    <defs><linearGradient id={gradient}><stop stopColor="currentColor" stopOpacity="0" /><stop offset=".3" stopColor="currentColor" stopOpacity=".35" /><stop offset=".7" stopColor="currentColor" stopOpacity=".85" /><stop offset="1" stopColor="currentColor" stopOpacity=".15" /></linearGradient></defs>
    <g className="messaging-wave-lines" stroke={`url(#${gradient})`} strokeWidth=".65">
      {Array.from({ length: 15 }, (_, index) => <path key={index} d={`M-80 ${196 + index * 3}C85 ${280 - index * 4} 135 ${37 + index * 6} 310 ${92 + index * 4}S530 ${274 - index * 5} 665 ${105 + index * 4} 827 ${260 - index * 7} 1025 ${-55 + index * 7}`} />)}
      {Array.from({ length: 5 }, (_, index) => <path key={`cross-${index}`} opacity=".5" d={`M-50 ${158 + index * 8}C150 ${65 + index * 9} 230 ${268 - index * 4} 435 ${137 + index * 7}S733 ${195 - index * 7} 1010 ${18 + index * 8}`} />)}
    </g>
    <g className="messaging-wave-trails" stroke="currentColor" strokeWidth="1" strokeLinecap="round" strokeDasharray="4 184 1 275">
      <path d="M-80 211C85 260 135 67 310 112S530 249 665 125 827 225 1025-20" />
      <path d="M-50 174C150 83 230 260 435 151S733 181 1010 34" />
    </g>
    <g className="messaging-wave-particles" fill="currentColor">
      {[[98,159],[155,118],[202,102],[244,94],[283,115],[338,131],[393,161],[446,177],[482,181],[533,177],[585,153],[621,129],[671,125],[716,143],[752,155],[789,155],[827,135],[865,102],[908,62],[325,53],[510,94],[712,55],[892,176],[132,203],[553,220]].map(([cx,cy],index) => <circle key={index} cx={cx} cy={cy} r={index % 5 === 0 ? 1.8 : .9} style={{ '--particle-delay': `${index % 7 * -.6}s` } as CSSProperties} />)}
    </g>
  </svg>;
}

export function SectionHeader({ icon: Icon, title, subtitle, count, actions }: { icon: LucideIcon; title: string; subtitle: string; count?: number | null; actions?: ReactNode }) {
  return <header className="messaging-section-header">
    <WaveBackground />
    <div className="messaging-section-title"><Icon aria-hidden="true" /><div><h1>{title}{count !== undefined && <span className="messaging-section-count" aria-label={count === null ? `${title} count unavailable` : `${count} ${title.toLowerCase()}`}>{count ?? '—'}</span>}</h1><p>{subtitle}</p></div></div>
    {actions && <div className="messaging-header-actions">{actions}</div>}
  </header>;
}

export interface ActionMenuItem { label: string; onSelect: () => void; icon?: LucideIcon; danger?: boolean; disabled?: boolean }
interface ActionMenuProps { label: string; items: ActionMenuItem[]; disabled?: boolean }

export function ActionMenu({ label, items, disabled = false }: ActionMenuProps) {
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [rendered, setRendered] = useState(false);
  const [position, setPosition] = useState<CSSProperties>({ visibility: 'hidden' });
  const initialFocus = useRef<'first' | 'last'>('first');
  const close = useCallback((restoreFocus = false) => { setOpen(false); if (restoreFocus) trigger.current?.focus({ preventScroll: true }); }, []);
  const show = (focus: 'first' | 'last' = 'first') => { initialFocus.current = focus; setPosition({ visibility: 'hidden' }); setRendered(true); setOpen(true); };

  useEffect(() => { if (disabled) close(); }, [disabled, close]);
  useEffect(() => {
    if (open || !rendered) return;
    const timer = window.setTimeout(() => setRendered(false), window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 120);
    return () => window.clearTimeout(timer);
  }, [open, rendered]);
  useEffect(() => {
    if (!open) return;
    const place = () => {
      const rect = trigger.current?.getBoundingClientRect();
      if (!rect) return;
      const width = Math.min(208, window.innerWidth - 24);
      const maximumHeight = Math.min(292, window.innerHeight - 24);
      const height = Math.min(panel.current?.scrollHeight || items.length * 43 + 12, maximumHeight);
      const below = rect.bottom + 7;
      const top = below + height <= window.innerHeight - 12 ? below : Math.max(12, rect.top - height - 7);
      setPosition({ top, left: Math.max(12, Math.min(rect.right - width, window.innerWidth - width - 12)), width, maxHeight: maximumHeight, visibility: 'visible' });
    };
    place();
    const focusFrame = window.requestAnimationFrame(() => {
      const enabled = panel.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)');
      (initialFocus.current === 'last' ? enabled?.[enabled.length - 1] : enabled?.[0])?.focus({ preventScroll: true });
    });
    const outside = (event: PointerEvent) => {
      const target = event.target;
      if (target instanceof Node && !trigger.current?.contains(target) && !panel.current?.contains(target)) close(Boolean(panel.current?.contains(document.activeElement)));
    };
    const escape = (event: globalThis.KeyboardEvent) => { if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); close(true); } };
    document.addEventListener('pointerdown', outside, true);
    document.addEventListener('keydown', escape);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => { window.cancelAnimationFrame(focusFrame); document.removeEventListener('pointerdown', outside, true); document.removeEventListener('keydown', escape); window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true); };
  }, [open, items.length, close]);

  const keyboard = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Tab') { close(true); return; }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const enabled = Array.from(panel.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? []);
    if (!enabled.length) return;
    const current = enabled.indexOf(document.activeElement as HTMLButtonElement);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? enabled.length - 1 : event.key === 'ArrowDown' ? (current + 1) % enabled.length : current < 0 ? enabled.length - 1 : (current - 1 + enabled.length) % enabled.length;
    enabled[next].focus();
  };

  return <>
    <button ref={trigger} type="button" className="messaging-icon-button messaging-menu-trigger" aria-label={label} aria-haspopup="menu" aria-expanded={open} aria-controls={rendered ? id : undefined} disabled={disabled} onClick={() => open ? close(true) : show()} onKeyDown={(event) => { if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); show(event.key === 'ArrowUp' ? 'last' : 'first'); } }}><MoreVertical aria-hidden="true" /></button>
    {rendered && createPortal(<div ref={panel} id={id} className={`messaging-action-menu${open ? ' is-open' : ' is-closing'}`} style={position} role="menu" aria-label={label} aria-hidden={!open} onKeyDown={keyboard} onBlur={(event) => { if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget as Node) && event.relatedTarget !== trigger.current) close(); }}>
      {items.map(({ label: itemLabel, icon: Icon, onSelect, danger, disabled: itemDisabled }) => <button key={itemLabel} type="button" role="menuitem" tabIndex={-1} className={danger ? 'is-danger' : ''} disabled={!open || itemDisabled} onClick={() => { close(true); onSelect(); }}>{Icon && <Icon aria-hidden="true" />}<span>{itemLabel}</span></button>)}
    </div>, trigger.current?.closest('[role="dialog"]') ?? document.body)}
  </>;
}
