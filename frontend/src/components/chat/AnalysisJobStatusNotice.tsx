import { RefreshCw } from 'lucide-react';
import { useState } from 'react';

import type { AnalysisProgressJob } from '@/types';
import AnalysisWarningDetails from '@/components/chat/AnalysisWarningDetails';
import WarningIcon from '@/components/ui/WarningIcon';

interface AnalysisJobStatusNoticeProps {
  job: AnalysisProgressJob;
  onRetry?: () => void | Promise<void>;
}

function getNotice(job: AnalysisProgressJob) {
  switch (job.status) {
    case 'queued':
      return {
        title: 'Analysis queued',
        description: 'Waiting for an analysis worker to start this message.',
        role: 'status' as const,
      };
    case 'partial':
      return {
        title: 'Analysis completed with limitations',
        description: 'Some content could not be fully inspected. Do not treat this content as cleared or safe.',
        role: 'status' as const,
      };
    case 'unsupported':
      return {
        title: 'Analysis completed with limitations',
        description: 'The attachment format could not be inspected. Do not treat this content as cleared or safe.',
        role: 'status' as const,
      };
    case 'timeout':
      return {
        title: 'Analysis timed out',
        description: 'The security analysis did not finish. Do not treat this content as cleared or safe.',
        role: 'alert' as const,
      };
    case 'failed':
      return {
        title: 'Analysis failed',
        description: 'No saved security result is available. Do not treat this content as cleared or safe.',
        role: 'alert' as const,
      };
    case 'completed':
      return {
        title: 'Analysis result unavailable',
        description: 'The job finished, but no saved security result is available. Do not treat this content as cleared or safe.',
        role: 'alert' as const,
      };
    default:
      return null;
  }
}

export default function AnalysisJobStatusNotice({
  job,
  onRetry,
}: AnalysisJobStatusNoticeProps) {
  const [retrying, setRetrying] = useState(false);
  const notice = getNotice(job);

  if (!notice) return null;

  const handleRetry = async () => {
    if (!onRetry || retrying) return;
    setRetrying(true);
    try {
      await onRetry();
    } finally {
      setRetrying(false);
    }
  };

  const failed = notice.role === 'alert';

  return (
    <section
      role={notice.role}
      aria-live={failed ? 'assertive' : 'polite'}
      aria-atomic="true"
      className={`mx-auto box-border w-full max-w-[780px] rounded-lg border px-3 py-2 ${
        failed
          ? 'border-rose-400/25 bg-rose-400/[0.06] text-rose-100'
          : 'border-amber-400/25 bg-amber-400/[0.05] text-amber-100'
      }`}
    >
      <div className="flex min-w-0 items-start gap-2">
        {!job.error?.trim() && (
          <WarningIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-current" />
        )}
        <div className="min-w-0 flex-1">
          <h3 className="text-xs font-semibold">{notice.title}</h3>
          <p className="mt-0.5 break-words text-[11px] leading-4 text-slate-200 [overflow-wrap:anywhere]">
            {notice.description}
          </p>
          {job.error?.trim() && (
            <div className="mt-1.5">
              <AnalysisWarningDetails
                label={notice.title}
                detail={job.error}
                failed={failed}
              />
            </div>
          )}
          {onRetry && (
            <button
              type="button"
              onClick={() => void handleRetry()}
              disabled={retrying}
              className="mt-2 inline-flex min-h-8 items-center gap-1.5 rounded-lg border border-slate-600/80 bg-slate-900/60 px-2.5 py-1 text-[10px] font-medium text-slate-100 transition-colors hover:border-teal-300/40 hover:text-teal-100 disabled:cursor-wait disabled:opacity-70"
            >
              <RefreshCw
                aria-hidden="true"
                className={`h-3.5 w-3.5 ${retrying ? 'animate-spin motion-reduce:animate-none' : ''}`}
              />
              {retrying ? 'Retrying analysis…' : 'Retry analysis'}
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
