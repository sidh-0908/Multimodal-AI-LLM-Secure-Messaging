import { useState, type ReactNode } from 'react';
import { Loader2, Search } from 'lucide-react';
import WarningIcon from '@/components/ui/WarningIcon';

interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  className?: string;
}

export default function SearchInput({ value, onChange, placeholder = 'Search...', className = '' }: SearchInputProps) {
  return (
    <div className={`relative ${className}`}>
      <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full bg-slate-800/60 border border-slate-700/50 rounded-lg pl-10 pr-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-teal-500/50 focus:border-transparent transition-all"
      />
    </div>
  );
}

interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center py-16 px-4 text-center">
      {icon && <div className="mb-4 text-slate-600">{icon}</div>}
      <h3 className="text-base font-medium text-slate-300 mb-1">{title}</h3>
      {description && <p className="text-sm text-slate-500 max-w-sm">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

interface ErrorStateProps {
  message: string;
  onRetry?: () => void | Promise<unknown>;
  isRetrying?: boolean;
  compact?: boolean;
}

function describeError(message: string) {
  const normalized = message.trim().replace(/\s+/g, ' ');
  const lower = normalized.toLowerCase();

  if (/failed to fetch|networkerror|network request failed|err_connection|connection refused|unable to reach|could not be reached/i.test(lower)) {
    return {
      title: 'SecureChat could not be reached',
      description: 'Check your connection and confirm the SecureChat server is available, then retry.',
      detail: undefined,
    };
  }
  if (/timeout|timed out|deadline exceeded/i.test(lower)) {
    return {
      title: 'The request took too long',
      description: 'The server or local AI service did not respond in time. Retry when it is available.',
      detail: undefined,
    };
  }
  if (/ollama|local model|model unavailable|model is not available/i.test(lower)) {
    return {
      title: 'The local AI service is unavailable',
      description: 'Check that Ollama is running with the configured model, then retry the analysis.',
      detail: undefined,
    };
  }
  if (/invalid response|invalid json|malformed output/i.test(lower)) {
    return {
      title: 'The server returned an unexpected response',
      description: 'Retry the request. If it continues, check the backend logs for the response error.',
      detail: undefined,
    };
  }
  if (/\b401\b|unauthorized|session expired/i.test(lower)) {
    return {
      title: 'Your session needs attention',
      description: 'Sign in again, then retry this request.',
      detail: undefined,
    };
  }

  return {
    title: 'We could not load this information',
    description: 'Retry the request. If it keeps failing, check the backend logs.',
    detail: undefined,
  };
}

export function ErrorState({ message, onRetry, isRetrying = false, compact = false }: ErrorStateProps) {
  const [retrying, setRetrying] = useState(false);
  const busy = isRetrying || retrying;
  const error = describeError(message);

  const handleRetry = async () => {
    if (!onRetry || busy) return;
    setRetrying(true);
    try {
      await onRetry();
    } catch {
      // The parent owns the error state; keep this alert mounted and retryable.
    } finally {
      setRetrying(false);
    }
  };

  if (compact) {
    return (
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/20 bg-slate-900/80 px-3 py-3 text-left" role="alert">
        <div className="flex min-w-0 flex-1 items-start gap-2.5">
          <WarningIcon variant="triangle" className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
          <div className="min-w-0">
            <p className="text-sm font-semibold text-slate-100">{error.title}</p>
            <p className="mt-0.5 text-xs leading-5 text-slate-400">{error.description}</p>
          </div>
        </div>
        {onRetry && (
          <button
            type="button"
            onClick={() => void handleRetry()}
            disabled={busy}
            aria-busy={busy}
            className="inline-flex min-h-9 shrink-0 items-center gap-2 rounded-lg border border-teal-400/25 bg-teal-500/10 px-3 text-xs font-medium text-teal-100 transition-colors hover:bg-teal-500/20 disabled:cursor-wait disabled:opacity-60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300"
          >
            {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
            {busy ? 'Retrying…' : 'Retry'}
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="mx-auto flex w-full max-w-xl flex-col items-center justify-center rounded-2xl border border-amber-500/20 bg-slate-900/80 px-5 py-8 text-center shadow-lg shadow-black/10" role="alert">
      <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-amber-400/20 bg-amber-400/10">
        <WarningIcon variant="triangle" className="h-5 w-5 text-amber-300" />
      </div>
      <h3 className="text-sm font-semibold text-slate-100">{error.title}</h3>
      <p className="mt-1 max-w-md text-sm leading-5 text-slate-400">{error.description}</p>
      {error.detail && <p className="mt-3 max-w-full break-words text-xs text-slate-500 [overflow-wrap:anywhere]">{error.detail}</p>}
      {onRetry && (
        <button
          type="button"
          onClick={() => void handleRetry()}
          disabled={busy}
          aria-busy={busy}
          className="mt-5 inline-flex min-h-10 items-center gap-2 rounded-lg border border-teal-400/25 bg-teal-500/10 px-4 text-sm font-medium text-teal-100 transition-colors hover:bg-teal-500/20 disabled:cursor-wait disabled:opacity-60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300"
        >
          {busy && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          {busy ? 'Retrying…' : 'Retry'}
        </button>
      )}
    </div>
  );
}
