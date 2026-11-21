import {
  CheckCircle2,
  Circle,
  Cpu,
  Loader2,
  MinusCircle,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

import type {
  AnalysisProgressJob,
  AnalysisProgressSnapshot,
} from '@/types';
import AnalysisWarningDetails from '@/components/chat/AnalysisWarningDetails';
import WarningIcon from '@/components/ui/WarningIcon';
import {
  calculateAnalysisProgress,
  normalizeAnalysisProgressStages,
} from '@/utils/analysisProgress';

interface AnalysisProgressProps {
  progress: AnalysisProgressSnapshot | null;
  job?: AnalysisProgressJob;
  onShowDetails?: () => void;
}

const stageStatusLabels: Record<string, string> = {
  pending: 'Pending',
  running: 'Running',
  waiting: 'Waiting',
  completed: 'Completed',
  warning: 'Warning',
  failed: 'Failed',
  skipped: 'Skipped',
  unavailable: 'Unavailable',
};

function getStageStatusIcon(status: string) {
  switch (status) {
    case 'completed':
      return <CheckCircle2 aria-hidden="true" className="h-5 w-5 shrink-0 text-emerald-300 drop-shadow-[0_0_8px_rgba(52,211,153,0.65)]" />;
    case 'running':
      return <Loader2 aria-hidden="true" className="h-5 w-5 shrink-0 animate-spin text-cyan-200 drop-shadow-[0_0_8px_rgba(103,232,249,0.65)] motion-reduce:animate-none" />;
    case 'waiting':
      return <Loader2 aria-hidden="true" className="h-5 w-5 shrink-0 animate-spin text-sky-200 motion-reduce:animate-none" />;
    case 'warning':
      return <WarningIcon variant="triangle" className="h-5 w-5 shrink-0 text-amber-300" />;
    case 'failed':
      return <XCircle aria-hidden="true" className="h-5 w-5 shrink-0 text-rose-300" />;
    case 'skipped':
      return <MinusCircle aria-hidden="true" className="h-5 w-5 shrink-0 text-slate-500" />;
    default:
      return <Circle aria-hidden="true" className="h-5 w-5 shrink-0 text-slate-600" />;
  }
}

function getStageStatusClass(status: string) {
  switch (status) {
    case 'completed':
      return 'border-emerald-400/20 bg-emerald-400/[0.055] text-slate-100';
    case 'running':
      return 'border-cyan-300/40 bg-cyan-300/[0.075] text-cyan-50';
    case 'waiting':
      return 'border-sky-300/30 bg-sky-300/[0.06] text-sky-50';
    case 'warning':
      return 'border-amber-300/35 bg-amber-300/[0.07] text-amber-50';
    case 'failed':
      return 'border-rose-300/35 bg-rose-300/[0.07] text-rose-50';
    default:
      return 'border-slate-700/80 bg-slate-950/45 text-slate-400';
  }
}

function getModelName(stages: ReturnType<typeof normalizeAnalysisProgressStages>): string {
  const stageLabel = stages.find((stage) => stage.id === 'local_llm_analysis')?.label ?? '';
  return stageLabel.match(/\(([^()]+)\)\s*$/)?.[1]?.trim() || 'qwen3:4b';
}

function formatElapsedTime(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const remainder = seconds % 60;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${remainder}s`;
  return `${remainder}s`;
}

export default function AnalysisProgress({
  progress,
  job: selectedJob,
  onShowDetails,
}: AnalysisProgressProps) {
  const currentJob = selectedJob ?? progress?.jobs.find(
    (job) => job.status === 'queued' || job.status === 'running',
  );

  if (!currentJob || (currentJob.status !== 'queued' && currentJob.status !== 'running')) {
    return null;
  }

  const stages = normalizeAnalysisProgressStages(currentJob.stages ?? []);
  const metrics = calculateAnalysisProgress(stages, currentJob.status);
  const currentStage = stages.find(
    (item) => item.id === currentJob.current_stage_id &&
      (item.status === 'running' || item.status === 'waiting'),
  ) ?? stages.find((item) => item.status === 'running' || item.status === 'waiting');
  const isWaiting = currentStage?.status === 'waiting';
  const isWaitingForModel = isWaiting && currentStage.id === 'local_llm_analysis';
  const isLocalModelRunning = currentStage?.id === 'local_llm_analysis' &&
    currentStage.status === 'running';
  const hasPercentage = currentJob.status === 'running' &&
    metrics.reliable &&
    metrics.percent !== null;
  const hasVisibleProgressFill = hasPercentage && metrics.percent! > 0;
  const showProgressActivity = currentJob.status === 'running';
  const showProgressShimmer = hasVisibleProgressFill && showProgressActivity;
  const hasReliableStageCount = currentJob.status === 'running' &&
    metrics.reliable && metrics.total > 0;
  const showJobLevelSpinner = currentJob.status === 'queued' ||
    (currentJob.status === 'running' && !currentStage);
  const modelName = getModelName(stages);

  const activity = currentJob.status === 'queued'
    ? currentJob.current_stage || progress?.message || 'Queued for security analysis'
    : isWaiting
      ? currentStage.detail || currentJob.current_stage || 'Waiting for local model capacity'
      : isLocalModelRunning
        ? currentStage.label
        : currentStage?.detail || currentJob.current_stage || 'Security analysis in progress';
  const statusLabel = currentJob.status === 'queued'
    ? 'Queued'
    : isWaitingForModel
      ? 'Waiting for local model'
      : isWaiting
        ? 'Waiting'
        : 'Analyzing';
  const progressSummary = currentJob.status === 'queued'
    ? 'Stage progress appears when a worker starts this analysis.'
    : isWaiting
      ? `${metrics.completed} of ${metrics.total} stages completed; waiting for ${isWaitingForModel ? 'local model capacity' : currentStage.label}.`
      : isLocalModelRunning
        ? `${metrics.completed} of ${metrics.total} stages completed; local model progress is not reported.`
        : hasPercentage
          ? `${metrics.completed} of ${metrics.total} stages completed; percentage is based on completed stages.`
          : 'Stage progress unavailable until the backend reports reliable stage states.';
  const metricValue = hasPercentage
    ? `${metrics.percent}%`
    : hasReliableStageCount
      ? `${metrics.completed}/${metrics.total}`
      : '—';
  const metricCaption = hasPercentage
    ? 'STAGES COMPLETE'
    : hasReliableStageCount
      ? 'STAGES COMPLETE'
      : currentJob.status === 'queued'
        ? 'WAITING FOR WORKER'
        : 'PROGRESS UNAVAILABLE';

  return (
    <section
      aria-label="AI Security Analysis"
      aria-busy="true"
      className="analysis-dashboard relative isolate mx-auto box-border w-full max-w-[780px] overflow-hidden rounded-xl border border-cyan-300/25 text-slate-100 shadow-[0_0_28px_rgba(8,145,178,0.1),inset_0_1px_0_rgba(255,255,255,0.035)]"
    >
      <div className="analysis-dashboard-content relative z-10">
        <header className="flex min-w-0 flex-wrap items-center gap-2 border-b border-cyan-200/10 bg-slate-950/25 px-3 py-2">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-cyan-200/35 bg-cyan-300/[0.09] text-cyan-200 shadow-[0_0_18px_rgba(34,211,238,0.12)]">
            <ShieldCheck aria-hidden="true" className="h-5 w-5 drop-shadow-[0_0_8px_rgba(103,232,249,0.6)]" />
          </div>
          <div className="min-w-0 flex-1 basis-52">
            <p className="text-[10px] font-semibold uppercase tracking-[0.22em] text-cyan-300/75">
              SecureChat workflow
            </p>
            <h3 className="mt-0.5 text-sm font-semibold tracking-wide text-white sm:text-base">
              AI Security Analysis
            </h3>
          </div>

          <div className="flex min-w-0 flex-wrap items-center gap-2 sm:justify-end">
            <span
              aria-label={`Analysis status: ${statusLabel}`}
              className={`inline-flex min-h-7 items-center rounded-full border px-2.5 py-0.5 text-[10px] font-semibold tracking-wide ${
                currentJob.status === 'queued'
                  ? 'border-amber-300/30 bg-amber-300/[0.08] text-amber-100'
                  : isWaiting
                    ? 'border-sky-300/35 bg-sky-300/[0.08] text-sky-100'
                    : 'border-cyan-300/30 bg-cyan-300/[0.07] text-cyan-100'
              }`}
            >
              {showJobLevelSpinner && (
                <Loader2
                  aria-hidden="true"
                  className="mr-1.5 h-3.5 w-3.5 shrink-0 animate-spin motion-reduce:animate-none"
                />
              )}
              {statusLabel}
            </span>
            {currentJob.status === 'running' && typeof currentJob.elapsed_seconds === 'number' && (
              <span
                className="inline-flex min-h-7 items-center rounded-full border border-slate-700/80 bg-slate-950/40 px-2.5 py-0.5 text-[9px] font-medium tabular-nums text-slate-300"
                aria-label={`Elapsed analysis time: ${formatElapsedTime(currentJob.elapsed_seconds)}`}
              >
                Elapsed {formatElapsedTime(currentJob.elapsed_seconds)}
              </span>
            )}
            <span className="inline-flex min-h-7 max-w-full items-center gap-1 rounded-full border border-cyan-200/15 bg-slate-950/45 px-2 py-0.5 text-[9px] font-medium text-cyan-100/90">
              <Cpu aria-hidden="true" className="h-3 w-3 shrink-0 text-cyan-300" />
              <span className="uppercase tracking-[0.1em] text-slate-400">Local LLM</span>
              <span className="break-all font-semibold text-cyan-100">{modelName}</span>
            </span>
            {currentJob.message_number != null && (
              <span className="inline-flex min-h-7 items-center rounded-full border border-slate-700/80 bg-slate-950/40 px-2.5 py-0.5 text-[9px] font-medium text-slate-300">
                Message #{currentJob.message_number}
              </span>
            )}
          </div>
        </header>

        <div className="space-y-2.5 p-2.5 sm:p-3">
          <div className="grid min-w-0 grid-cols-1 gap-2 rounded-lg border border-cyan-200/15 bg-slate-950/45 p-2.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.025)] sm:grid-cols-[minmax(0,1fr)_auto] sm:items-center sm:px-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-cyan-300/80">
                  Current workflow stage
                </p>
                <span aria-hidden="true" className="hidden h-px w-10 bg-cyan-300/25 sm:block" />
                <span className="text-[10px] font-medium uppercase tracking-[0.14em] text-slate-500">
                  7-stage analysis
                </span>
              </div>
              <p className="mt-1 break-words text-xs font-medium leading-4 text-slate-100 sm:text-sm">
                {activity}
              </p>
              <p className="mt-0.5 break-words text-[10px] leading-4 text-slate-400">
                {progressSummary}
              </p>
            </div>

            <div className="flex min-w-0 items-center justify-between gap-2 border-t border-cyan-200/10 pt-2 sm:min-w-28 sm:justify-end sm:border-l sm:border-t-0 sm:pl-3 sm:pt-0 sm:text-right">
              <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-500 sm:hidden">
                Workflow progress
              </p>
              <div>
                <p
                  aria-label={hasPercentage
                    ? `Analysis progress ${metrics.percent} percent`
                    : hasReliableStageCount
                      ? `${metrics.completed} of ${metrics.total} stages completed`
                      : metricCaption.toLowerCase()}
                  className="bg-gradient-to-b from-white via-cyan-100 to-cyan-300 bg-clip-text text-3xl font-bold leading-none tracking-tight text-transparent tabular-nums drop-shadow-[0_0_14px_rgba(34,211,238,0.18)] sm:text-4xl"
                >
                  {metricValue}
                </p>
                <p className="mt-1 text-[8px] font-semibold uppercase tracking-[0.14em] text-cyan-200/70">
                  {metricCaption}
                </p>
              </div>
            </div>
          </div>

          <div
            className="analysis-progress-track relative h-2.5 overflow-hidden rounded-full border border-cyan-100/15 bg-slate-950/80 shadow-[inset_0_1px_5px_rgba(0,0,0,0.7)]"
            role="progressbar"
            aria-label="Security analysis progress"
            aria-valuemin={hasPercentage ? 0 : undefined}
            aria-valuemax={hasPercentage ? 100 : undefined}
            aria-valuenow={hasPercentage ? metrics.percent! : undefined}
            aria-valuetext={hasPercentage ? undefined : progressSummary}
          >
            {hasVisibleProgressFill && (
              <div
                className={`analysis-progress-fill relative h-full overflow-hidden rounded-full bg-gradient-to-r from-cyan-500 via-teal-300 to-cyan-200 shadow-[0_0_12px_rgba(34,211,238,0.5)] transition-[width] duration-500 ease-out motion-reduce:transition-none ${
                  showProgressShimmer ? 'analysis-progress-fill-active' : ''
                }`}
                style={{ width: `${metrics.percent}%` }}
              />
            )}
            {showProgressActivity && (
              <span
                aria-hidden="true"
                className="analysis-progress-activity pointer-events-none absolute inset-y-0 left-0 z-10 w-[18%] rounded-full bg-gradient-to-r from-transparent via-cyan-100/90 to-transparent shadow-[0_0_10px_rgba(103,232,249,0.55)]"
              />
            )}
          </div>

          <ol className="analysis-stage-grid min-w-0" aria-label="Analysis stages">
            {stages.map((item, index) => {
              const statusLabel = stageStatusLabels[item.status] ?? 'Unavailable';
              const isCurrent = item.id === currentJob.current_stage_id &&
                (item.status === 'running' || item.status === 'waiting');
              const warningDetail = item.detail?.trim() &&
                (item.status === 'warning' || item.status === 'failed')
                ? item.detail
                : null;
              const statusDetail = item.detail?.trim() && item.status === 'waiting'
                ? item.detail
                : null;
              const transitionClass = item.status === 'completed'
                ? 'analysis-stage-completed'
                : item.status === 'warning'
                  ? 'analysis-stage-warning'
                  : item.status === 'failed'
                    ? 'analysis-stage-failed'
                    : '';
              return (
                <li
                  key={`${currentJob.job_id}-${item.id}`}
                  aria-label={`Stage ${index + 1}, ${item.label}: ${statusLabel}`}
                  className={`analysis-stage-card flex min-h-14 min-w-0 items-center gap-2 rounded-lg border px-2.5 py-2 transition-[border-color,background-color,box-shadow,transform] duration-200 motion-reduce:transition-none ${transitionClass} ${getStageStatusClass(item.status)} ${
                    isCurrent
                      ? 'analysis-stage-card-current -translate-y-0.5 shadow-[0_0_22px_rgba(34,211,238,0.1)]'
                      : 'hover:-translate-y-0.5 hover:border-cyan-200/25 hover:shadow-[0_8px_24px_rgba(8,145,178,0.08)]'
                  }`}
                >
                  {!warningDetail && (
                    <span className="shrink-0" aria-hidden="true">
                      {getStageStatusIcon(item.status)}
                    </span>
                  )}
                  <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                    <span className="block text-[11px] font-medium leading-4 text-inherit">
                      <span className="mr-1 text-[9px] font-semibold tabular-nums text-slate-500">
                        {String(index + 1).padStart(2, '0')}
                      </span>
                      {item.label}
                    </span>
                    {statusDetail && (
                      <span className={`mt-0.5 block whitespace-pre-wrap break-words text-[9px] leading-3.5 [overflow-wrap:anywhere] ${
                        item.status === 'failed'
                          ? 'text-rose-200/90'
                          : item.status === 'warning'
                            ? 'text-amber-100/90'
                            : 'text-sky-100/85'
                      }`}>
                        {statusDetail}
                      </span>
                    )}
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    {warningDetail && (
                      <AnalysisWarningDetails
                        label={`Stage ${index + 1}: ${item.label}`}
                        detail={warningDetail}
                        failed={item.status === 'failed'}
                      />
                    )}
                    <span className={`text-[8px] font-semibold uppercase tracking-[0.06em] ${
                      item.status === 'completed'
                        ? 'text-emerald-200'
                        : item.status === 'running'
                          ? 'text-cyan-100'
                          : item.status === 'waiting'
                            ? 'text-sky-100'
                            : item.status === 'warning'
                              ? 'text-amber-100'
                              : item.status === 'failed'
                                ? 'text-rose-100'
                                : 'text-slate-500'
                    }`}>
                      {statusLabel}
                    </span>
                  </span>
                </li>
              );
            })}
          </ol>

          <p className="sr-only" role="status" aria-live="polite" aria-atomic="true">
            {statusLabel}. {activity}. {progressSummary}
          </p>

          {stages.every((item) => item.status === 'unavailable') && currentJob.status === 'running' && (
            <p className="rounded-lg border border-amber-300/20 bg-amber-300/[0.05] px-3 py-2 text-[11px] leading-5 text-amber-100/90">
              The backend has not reported stage states for this active job yet. No percentage is estimated.
            </p>
          )}

          {onShowDetails && (
            <button
              type="button"
              onClick={onShowDetails}
              className="inline-flex min-h-8 items-center rounded-lg border border-cyan-200/20 bg-cyan-300/[0.045] px-2.5 py-1 text-[10px] font-semibold text-cyan-200 transition-colors hover:border-cyan-200/45 hover:bg-cyan-300/[0.08] hover:text-white focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-200"
            >
              View saved result
            </button>
          )}
        </div>
      </div>
    </section>
  );
}
