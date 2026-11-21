import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import WarningIcon from '@/components/ui/WarningIcon';
import { redactDiagnosticText } from '@/utils/diagnostics';

interface AnalysisWarningDetailsProps {
  label: string;
  detail: string;
  failed?: boolean;
}

interface PopoverPosition {
  top: number;
  left: number;
  width: number;
}

export default function AnalysisWarningDetails({
  label,
  detail,
  failed = false,
}: AnalysisWarningDetailsProps) {
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState<PopoverPosition | null>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const id = useId();
  const panelId = `analysis-warning-${id}`;
  const headingId = `${panelId}-heading`;
  const triggerLabel = `${failed ? 'Failure' : 'Warning'} details for ${label}`;
  const panelTone = failed
    ? 'border-rose-300/35 shadow-[0_12px_40px_rgba(0,0,0,0.65),0_0_24px_rgba(244,63,94,0.14)]'
    : 'border-amber-300/35 shadow-[0_12px_40px_rgba(0,0,0,0.65),0_0_24px_rgba(245,158,11,0.14)]';
  const triggerTone = failed
    ? 'border-rose-300/60 bg-rose-300/[0.12] text-rose-200 shadow-[0_0_10px_rgba(244,63,94,0.12)] hover:border-rose-200 hover:bg-rose-300/20 hover:text-rose-100 focus-visible:outline-rose-200'
    : 'border-amber-300/60 bg-amber-300/[0.12] text-amber-200 shadow-[0_0_10px_rgba(245,158,11,0.12)] hover:border-amber-200 hover:bg-amber-300/20 hover:text-amber-100 focus-visible:outline-amber-200';

  useEffect(() => {
    if (!open) {
      setPosition(null);
      return;
    }

    const placePanel = () => {
      const trigger = triggerRef.current;
      const panel = panelRef.current;
      if (!trigger || !panel) return;

      const viewportWidth = document.documentElement.clientWidth || window.innerWidth;
      const viewportHeight = document.documentElement.clientHeight || window.innerHeight;
      const width = Math.min(352, viewportWidth - 24);
      const triggerRect = trigger.getBoundingClientRect();
      const panelHeight = panel.offsetHeight;
      const left = Math.max(
        12,
        Math.min(
          triggerRect.left + triggerRect.width / 2 - width / 2,
          viewportWidth - width - 12,
        ),
      );
      const below = triggerRect.bottom + 8;
      const top = below + panelHeight <= viewportHeight - 12
        ? below
        : Math.max(12, triggerRect.top - panelHeight - 8);

      setPosition({ top, left, width });
    };

    const dismissOutside = (event: PointerEvent) => {
      const target = event.target;
      if (!(target instanceof Node)) return;
      if (triggerRef.current?.contains(target) || panelRef.current?.contains(target)) return;
      setOpen(false);
    };

    const dismissOnEscape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      setOpen(false);
      triggerRef.current?.focus();
    };

    placePanel();
    document.addEventListener('pointerdown', dismissOutside, true);
    document.addEventListener('keydown', dismissOnEscape);
    window.addEventListener('resize', placePanel);
    window.addEventListener('scroll', placePanel, true);

    return () => {
      document.removeEventListener('pointerdown', dismissOutside, true);
      document.removeEventListener('keydown', dismissOnEscape);
      window.removeEventListener('resize', placePanel);
      window.removeEventListener('scroll', placePanel, true);
    };
  }, [open]);

  const panel = open && typeof document !== 'undefined'
    ? createPortal(
        <div
          ref={panelRef}
          id={panelId}
          role="region"
          aria-labelledby={headingId}
          className={`fixed z-[1000] max-h-[calc(100vh-1.5rem)] overflow-y-auto rounded-lg border bg-slate-950 p-3 text-left text-amber-50 ${panelTone}`}
          style={{
            top: position?.top ?? 12,
            left: position?.left ?? 12,
            width: position?.width ?? 'min(22rem, calc(100vw - 1.5rem))',
            visibility: position ? 'visible' : 'hidden',
          }}
        >
          <div className="flex items-start gap-2">
            <div className="min-w-0 flex-1">
              <h4 id={headingId} className={`pr-2 text-xs font-semibold leading-4 ${failed ? 'text-rose-100' : 'text-amber-100'}`}>
                {label}
              </h4>
              <p className="mt-1 whitespace-pre-wrap break-words text-[11px] leading-4 text-slate-200 [overflow-wrap:anywhere]">
                {redactDiagnosticText(detail)}
              </p>
            </div>
            <button
              type="button"
              aria-label={`Close ${failed ? 'failure' : 'warning'} details for ${label}`}
              title="Close details"
              onClick={() => {
                setOpen(false);
                triggerRef.current?.focus();
              }}
              className={`-mr-1 -mt-1 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-slate-400 hover:bg-slate-800 hover:text-white focus-visible:outline-2 focus-visible:outline-offset-1 ${failed ? 'focus-visible:outline-rose-200' : 'focus-visible:outline-amber-200'}`}
            >
              <X aria-hidden="true" className="h-4 w-4" />
            </button>
          </div>
        </div>,
        document.body,
      )
    : null;

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        aria-label={triggerLabel}
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        title={triggerLabel}
        onClick={() => setOpen((previous) => !previous)}
        className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full border leading-none transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 ${triggerTone}`}
      >
        <WarningIcon className="h-4 w-4" />
      </button>
      {panel}
    </>
  );
}
