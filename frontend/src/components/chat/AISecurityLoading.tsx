import { Check, CircleAlert, MessageSquare, Minus, ShieldCheck, X } from 'lucide-react';
import type { AnalysisProgressJob, AnalysisProgressSnapshot, AnalysisProgressStageStatus } from '@/types';
import AnalysisWarningDetails from './AnalysisWarningDetails';
import { calculateAnalysisProgress, normalizeAnalysisProgressStages } from '@/utils/analysisProgress';
import './ai-security-loading.css';

interface AISecurityLoadingProps {
  progress: AnalysisProgressSnapshot | null;
  job?: AnalysisProgressJob;
  messageNumber?: number;
}

const statusLabels: Record<AnalysisProgressStageStatus, string> = {
  pending: 'Pending', running: 'Running', waiting: 'Waiting', completed: 'Completed',
  warning: 'Warning', failed: 'Failed', skipped: 'Skipped', unavailable: 'Unavailable',
};

/** Decorative wave lines; processing state comes exclusively from the backend job. */
function WorkflowWaves() {
  return (
    <svg className="ais-loading-waves" viewBox="0 0 1932 666" preserveAspectRatio="none" aria-hidden="true">
      <svg x="720" width="1212" height="163" viewBox="720 0 1212 163" overflow="hidden">
        <g fill="none" stroke="currentColor" opacity=".6">
          {Array.from({ length: 15 }, (_, index) => (
            <path key={`top-${index}`} opacity={0.4 - index * 0.02}
              d={`M 620 ${95 + index * 3} C 850 ${60 + index * 5}, 920 ${220 - index * 2}, 1130 ${100 + index * 6} S 1350 ${85 + index * 5}, 1460 ${150 + index * 3} S 1720 168, 1870 162`} />
          ))}
        </g>
      </svg>
      <g fill="none" stroke="currentColor">
        {Array.from({ length: 12 }, (_, index) => (
          <path key={`bottom-${index}`} opacity={0.09 + index * 0.009}
            d={`M 580 ${700 + index * 6} C 1000 ${715 - index * 2}, 1210 ${600 + index * 7}, 1510 ${590 + index * 8} S 1840 ${590 + index * 5}, 1960 ${535 + index * 7}`} />
        ))}
      </g>
      <g fill="currentColor" opacity=".5">
        <circle cx="1089" cy="73" r="3" /><circle cx="1120" cy="92" r="2" />
        <circle cx="1379" cy="30" r="3.5" /><circle cx="1409" cy="50" r="2.5" />
        <circle cx="975" cy="101" r="2.7" /><circle cx="934" cy="87" r="2" />
        <circle cx="1540" cy="115" r="2" /><circle cx="1572" cy="135" r="2" />
      </g>
    </svg>
  );
}

function StageSymbol({ status }: { status: AnalysisProgressStageStatus }) {
  return (
    <span className={`ais-loading-stage-symbol is-${status}`} aria-hidden="true">
      {status === 'completed' ? <Check /> : status === 'failed' ? <X />
        : status === 'warning' ? <CircleAlert /> : status === 'skipped' ? <Minus /> : null}
    </span>
  );
}

function StageLabel({ id, label }: { id: string; label: string }) {
  const firstLine = id === 'file_inspection' ? 'Identifying file type'
    : id === 'evidence_extraction' ? 'Extracting'
      : id === 'local_llm_analysis' ? 'Running local LLM' : '';
  return firstLine && label.startsWith(firstLine)
    ? <>{firstLine}<span className="ais-loading-stage-line">{label.slice(firstLine.length)}</span></>
    : <>{label}</>;
}

export default function AISecurityLoading({ progress, job, messageNumber }: AISecurityLoadingProps) {
  const currentJob = job ?? progress?.jobs.find((candidate) => candidate.status === 'running');
  // A queued request is not evidence that a worker has begun analysis.
  if (!currentJob || currentJob.status !== 'running') return null;

  const stages = normalizeAnalysisProgressStages(currentJob.stages ?? []);
  const metrics = calculateAnalysisProgress(stages, currentJob.status);
  const currentStage = stages.find((stage) => stage.id === currentJob.current_stage_id &&
    (stage.status === 'running' || stage.status === 'waiting')) ??
    stages.find((stage) => stage.status === 'running' || stage.status === 'waiting');
  const percent = metrics.reliable ? metrics.percent : null;
  const number = messageNumber ?? currentJob.message_number ?? currentJob.message_id;
  const status = currentStage?.status === 'waiting' ? 'Waiting' : 'Analyzing';
  const activity = currentStage?.status === 'waiting'
    ? currentStage.detail || currentJob.current_stage || 'Waiting for local model capacity'
    : currentStage?.label || currentJob.current_stage || 'Security analysis in progress';
  const summary = metrics.reliable
    ? `${metrics.completed} of ${metrics.total} stages completed`
    : 'Waiting for workflow progress';

  return (
    <section className="ais-loading" aria-label={`AI Security Analysis for message ${number}`}
      aria-busy="true" data-message-id={currentJob.message_id} data-job-id={currentJob.job_id}>
      <div className="ais-loading-surface">
        <WorkflowWaves />
        <header className="ais-loading-header">
          <div className="ais-loading-shield"><ShieldCheck aria-hidden="true" /></div>
          <div className="ais-loading-heading">
            <div className="ais-loading-title-row">
              <h3>AI Security Analysis</h3>
              <span className="ais-loading-status"><i aria-hidden="true" />{status}</span>
            </div>
            <p className="ais-loading-activity">{activity}</p>
          </div>
          <span className="ais-loading-message"><MessageSquare aria-hidden="true" />Message #{number}</span>
          <svg className={`ais-loading-ring${percent === null ? ' is-indeterminate' : ''}`}
            viewBox="0 0 80 80" aria-hidden="true">
            <circle className="ais-loading-ring-track" cx="40" cy="40" r="33" />
            <circle className="ais-loading-ring-value" cx="40" cy="40" r="33" pathLength="100"
              strokeDasharray={`${percent ?? 25} 100`} transform="rotate(-90 40 40)" />
          </svg>
        </header>

        <div className="ais-loading-workflow">
          <div className="ais-loading-progress-heading">
            <h4>Workflow progress</h4><span className="ais-loading-summary">{summary}</span>
            <strong className="ais-loading-percentage">{percent === null ? '—' : <>{percent}<small>%</small></>}</strong>
          </div>
          <div className={`ais-loading-progress-track${percent === null ? ' is-indeterminate' : ''}`}
            role="progressbar" aria-label="Completed security workflow stages" aria-valuemin={0} aria-valuemax={100}
            aria-valuenow={percent ?? undefined} aria-valuetext={summary}>
            {percent !== null && percent > 0 && <span className="ais-loading-progress-fill" style={{ width: `${percent}%` }} />}
          </div>
        </div>

        <ol className="ais-loading-stages">
          {stages.map((stage, index) => (
            <li key={stage.id} className={`ais-loading-stage is-${stage.status}`}
              aria-label={`Stage ${index + 1}, ${stage.label}: ${statusLabels[stage.status]}`}>
              <StageSymbol status={stage.status} />
              <span className="ais-loading-stage-number" aria-hidden="true">{index + 1}.</span>
              <span className="ais-loading-stage-label"><StageLabel id={stage.id} label={stage.label} /></span>
              <span className="ais-loading-stage-actions">
                {(stage.status === 'warning' || stage.status === 'failed') && stage.detail &&
                  <AnalysisWarningDetails label={`Stage ${index + 1}: ${stage.label}`} detail={stage.detail} failed={stage.status === 'failed'} />}
                <span className="ais-loading-stage-status">{statusLabels[stage.status]}</span>
              </span>
            </li>
          ))}
        </ol>
        <p className="ais-loading-announcement" role="status" aria-live="polite" aria-atomic="true">
          {status}. {activity}. {summary}.{percent === null ? ' Stage progress is unavailable.' : ' Percentage is based on completed stages.'}
        </p>
      </div>
    </section>
  );
}
