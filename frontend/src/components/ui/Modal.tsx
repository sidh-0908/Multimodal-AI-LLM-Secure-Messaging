import { type ReactNode, useEffect, useId, useRef } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title?: string;
  children: ReactNode;
  size?: 'sm' | 'md' | 'lg' | 'xl' | 'report';
  className?: string;
  contentClassName?: string;
  footer?: ReactNode;
}

const sizes = {
  sm: 'max-w-md',
  md: 'max-w-lg',
  lg: 'max-w-2xl',
  xl: 'max-w-4xl',
  report: 'max-w-[1296px]',
};

export default function Modal({ open, onClose, title, children, size = 'md', footer, className = '', contentClassName = '' }: ModalProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const onCloseRef = useRef(onClose);
  const titleId = useId();

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!open) return;

    const previousFocus = document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const focusFrame = window.requestAnimationFrame(() => {
      if (closeButtonRef.current) {
        closeButtonRef.current.focus();
      } else {
        dialogRef.current?.focus();
      }
    });

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onCloseRef.current();
        return;
      }

      if (event.key !== 'Tab') return;

      const focusable = Array.from(
        dialogRef.current?.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), summary, [tabindex]'
        ) ?? []
      ).filter((element) => {
        if (
          element.tabIndex < 0
          || element.matches(':disabled')
          || element.closest('[inert]')
          || element.getClientRects().length === 0
          || window.getComputedStyle(element).visibility !== 'visible'
        ) return false;

        // Chromium can retain layout rectangles for content in closed details.
        // Only its first direct summary remains in the keyboard tab sequence;
        // every enclosing disclosure must also allow the candidate through.
        let ancestor = element.parentElement;
        while (ancestor && ancestor !== dialogRef.current) {
          if (
            ancestor instanceof HTMLDetailsElement
            && !ancestor.open
            && !ancestor.querySelector(':scope > summary')?.contains(element)
          ) return false;
          ancestor = ancestor.parentElement;
        }
        return true;
      });

      if (focusable.length === 0) {
        event.preventDefault();
        dialogRef.current?.focus();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const focusOutsideSequence = !focusable.includes(document.activeElement as HTMLElement);
      if (event.shiftKey && (document.activeElement === first || focusOutsideSequence)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || focusOutsideSequence)) {
        event.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.cancelAnimationFrame(focusFrame);
      window.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = previousOverflow;
      if (previousFocus?.isConnected) {
        previousFocus.focus({ preventScroll: true });
      }
    };
  }, [open]);

  if (!open) return null;

  const dialog = (
    <div className="fixed inset-0 z-50 flex items-center justify-center overflow-y-auto p-3 sm:p-4 animate-fadeIn">
      <button
        type="button"
        tabIndex={-1}
        aria-label="Close dialog"
        className="absolute inset-0 cursor-default bg-black/65 backdrop-blur-sm"
        onClick={onClose}
      />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={title ? titleId : undefined}
        aria-label={title ? undefined : 'Dialog'}
        tabIndex={-1}
        className={`relative flex max-h-[min(90vh,56rem)] w-full min-w-0 ${sizes[size]} flex-col overflow-hidden rounded-2xl border border-slate-700/60 bg-slate-900 shadow-2xl outline-none animate-slideUp ${className}`}
      >
        {title && (
          <div className="flex shrink-0 items-center justify-between gap-3 border-b border-slate-700/50 px-4 py-3.5 sm:px-6">
            <h2 id={titleId} className="min-w-0 break-words text-lg font-semibold text-slate-100">{title}</h2>
            <button ref={closeButtonRef} type="button" onClick={onClose} aria-label="Close dialog" className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-lg text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300">
              <X className="w-5 h-5" />
            </button>
          </div>
        )}
        <div className={`min-h-0 min-w-0 flex-1 overflow-x-hidden overflow-y-auto px-4 py-5 sm:px-6 ${contentClassName}`}>{children}</div>
        {footer && <div className="shrink-0 border-t border-slate-700/50 px-4 py-3 sm:px-6 sm:py-4">{footer}</div>}
      </div>
    </div>
  );
  return typeof document === 'undefined' ? dialog : createPortal(dialog, document.body);
}
