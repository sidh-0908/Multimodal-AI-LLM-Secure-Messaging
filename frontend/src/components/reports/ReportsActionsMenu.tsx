import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { MoreVertical, RefreshCw, Trash2 } from 'lucide-react';

interface ReportsActionsMenuProps {
  disabledRefresh: boolean;
  disabledDelete: boolean;
  onRefresh: () => void;
  onDeleteAll: () => void;
}

export default function ReportsActionsMenu({ disabledRefresh, disabledDelete, onRefresh, onDeleteAll }: ReportsActionsMenuProps) {
  const [open, setOpen] = useState(false);
  const [rendered, setRendered] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const initialFocus = useRef<'first' | 'last'>('first');
  const menuId = useId();

  const close = useCallback((restoreFocus = false) => {
    setOpen(false);
    if (restoreFocus) triggerRef.current?.focus({ preventScroll: true });
  }, []);

  const show = (focus: 'first' | 'last' = 'first') => {
    initialFocus.current = focus;
    setRendered(true);
    setOpen(true);
  };

  useEffect(() => {
    if (open || !rendered) return;
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const timer = window.setTimeout(() => setRendered(false), reducedMotion ? 0 : 140);
    return () => window.clearTimeout(timer);
  }, [open, rendered]);

  useEffect(() => {
    if (!open) return;
    const focusFrame = window.requestAnimationFrame(() => {
      // The panel reserves its own header row, so short viewports can scroll
      // it into view without covering or clipping the search/filter controls.
      panelRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' });
      const items = panelRef.current?.querySelectorAll<HTMLButtonElement>('button:not([disabled])');
      const target = initialFocus.current === 'last' ? items?.[items.length - 1] : items?.[0];
      (target ?? panelRef.current)?.focus({ preventScroll: true });
    });
    const outside = (event: PointerEvent) => {
      const target = event.target;
      if (target instanceof Node && !triggerRef.current?.contains(target) && !panelRef.current?.contains(target)) {
        // A non-focusable outside target must not leave focus in the hidden panel.
        close(Boolean(panelRef.current?.contains(document.activeElement)));
      }
    };
    const escape = (event: globalThis.KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      close(true);
    };
    document.addEventListener('pointerdown', outside, true);
    document.addEventListener('keydown', escape);
    return () => {
      window.cancelAnimationFrame(focusFrame);
      document.removeEventListener('pointerdown', outside, true);
      document.removeEventListener('keydown', escape);
    };
  }, [open, close]);

  const moveFocus = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Tab') {
      // Restore the trigger before the native Tab action chooses the next field.
      close(true);
      return;
    }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const items = Array.from(panelRef.current?.querySelectorAll<HTMLButtonElement>('button:not([disabled])') ?? []);
    if (!items.length) return;
    const current = items.indexOf(document.activeElement as HTMLButtonElement);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? items.length - 1
      : event.key === 'ArrowDown' ? (current + 1) % items.length : current < 0 ? items.length - 1 : (current - 1 + items.length) % items.length;
    items[next].focus();
  };

  const runAction = (action: () => void) => {
    close(true);
    action();
  };

  return <div className="reports-actions-menu">
    <button
      ref={triggerRef}
      type="button"
      className="reports-icon-button"
      aria-label="Reports actions"
      aria-haspopup="menu"
      aria-controls={rendered ? menuId : undefined}
      aria-expanded={open}
      onClick={() => open ? close(true) : show()}
      onKeyDown={(event) => {
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
          event.preventDefault();
          show(event.key === 'ArrowUp' ? 'last' : 'first');
        }
      }}
    ><MoreVertical aria-hidden="true" /></button>
    {rendered && <div
      ref={panelRef}
      id={menuId}
      role="menu"
      aria-label="Report actions"
      aria-hidden={!open}
      tabIndex={-1}
      className={`reports-menu-panel${open ? ' is-open' : ' is-closing'}`}
      onKeyDown={moveFocus}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null) && event.relatedTarget !== triggerRef.current) close();
      }}
    >
      <button type="button" role="menuitem" tabIndex={-1} disabled={!open || disabledRefresh} onClick={() => runAction(onRefresh)}><RefreshCw aria-hidden="true" />Refresh reports</button>
      <button type="button" role="menuitem" tabIndex={-1} disabled={!open || disabledDelete} onClick={() => runAction(onDeleteAll)}><Trash2 aria-hidden="true" />Delete all reports</button>
    </div>}
  </div>;
}
