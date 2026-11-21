import { ShieldAlert, ShieldCheck } from 'lucide-react';
import { Link } from 'react-router-dom';

import AnalysisWarningDetails from '@/components/chat/AnalysisWarningDetails';
import Badge from '@/components/ui/Badge';
import WarningIcon from '@/components/ui/WarningIcon';
import ConfidenceAssessmentSummary from '@/components/analysis/ConfidenceAssessmentSummary';
import type { ConfidenceAssessment, ThreatAssessment } from '@/types';
import { formatAnalysisStatus } from '@/utils/analysisDisplay';

interface AnalysisOutcomeCardProps {
  outcome?: ThreatAssessment['outcome'] | null;
  riskLevel?: string | null;
  processingStatus?: string | null;
  category?: string | null;
  explanation?: string | null;
  confidenceAssessment?: ConfidenceAssessment | null;
  recommendedAction?: string | null;
  reportId?: number | null;
  warnings?: readonly string[];
  compact?: boolean;
  embedded?: boolean;
  warningFailed?: boolean;
  summaryOnly?: boolean;
  headlineOverride?: string;
  scopedDocumentComplete?: boolean;
}

const incompleteStatuses = new Set([
  'partial',
  'unsupported',
  'failed',
  'timeout',
  'incomplete',
  'completed_with_warnings',
]);
const successfulStatuses = new Set(['complete', 'completed']);

export default function AnalysisOutcomeCard({
  outcome,
  riskLevel,
  processingStatus,
  category,
  explanation,
  confidenceAssessment,
  recommendedAction,
  reportId,
  warnings = [],
  compact = false,
  embedded = false,
  warningFailed = false,
  summaryOnly = false,
  headlineOverride,
  scopedDocumentComplete = false,
}: AnalysisOutcomeCardProps) {
  const uniqueWarnings = warnings
    .filter((warning) => typeof warning === 'string' && warning.trim())
    .map((warning) => warning.trim())
    .filter((warning, index, all) =>
      all.findIndex((candidate) => candidate.toLocaleLowerCase() === warning.toLocaleLowerCase()) === index,
    );
  const processingKey = processingStatus?.toLowerCase() ?? '';
  const incomplete = incompleteStatuses.has(processingKey) && !scopedDocumentComplete;
  const hasLimitations = incomplete ||
    !successfulStatuses.has(processingKey) ||
    uniqueWarnings.length > 0 ||
    outcome === 'Unable to Determine' ||
    !outcome;
  const safeOutcome = outcome === 'No Threat Detected' && (!hasLimitations || scopedDocumentComplete);
  const confirmedThreat = outcome === 'Threat Detected';
  const tone = confirmedThreat
    ? 'border-red-500/25 bg-red-500/[0.055]'
    : safeOutcome
      ? 'border-emerald-500/25 bg-emerald-500/[0.045]'
      : 'border-amber-500/25 bg-amber-500/[0.055]';
  const displayOutcome = outcome ?? 'Assessment unavailable';
  const displayRisk = outcome && outcome !== 'Unable to Determine'
    ? riskLevel || 'Undetermined'
    : outcome === 'Unable to Determine'
      ? riskLevel || 'Undetermined'
      : 'Unavailable';
  const action = confirmedThreat
    ? recommendedAction || 'Do Not Open'
    : safeOutcome
      ? recommendedAction || 'May Open'
      : 'Cannot Determine Safely';
  const categoryLabel = !outcome
    ? 'Saved category (not validated)'
    : outcome === 'Unable to Determine'
      ? 'Preliminary category'
      : 'Threat category';
  const containerClass = embedded
    ? 'space-y-2.5'
    : `space-y-3 rounded-xl border ${compact ? 'p-3' : 'p-4'} ${tone}`;

  if (summaryOnly) {
    return (
      <div className="analysis-result-outcome-copy">
        <span className="analysis-result-eyebrow">SECURITY ASSESSMENT</span>
        <h3 title={headlineOverride ?? displayOutcome}>{headlineOverride ?? displayOutcome}</h3>
        <p title={explanation ?? undefined}>
          {explanation || 'Not enough verified evidence to classify safely.'}
        </p>
      </div>
    );
  }

  return (
    <section aria-label="Security assessment" className={containerClass}>
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        {confirmedThreat ? (
          <ShieldAlert aria-hidden="true" className="h-5 w-5 shrink-0 text-red-400" />
        ) : safeOutcome ? (
          <ShieldCheck aria-hidden="true" className="h-5 w-5 shrink-0 text-emerald-400" />
        ) : (
          <WarningIcon variant="triangle" className="h-5 w-5 shrink-0 text-amber-400" />
        )}
        <h3 className="min-w-0 flex-1 break-words text-sm font-semibold text-slate-100 [overflow-wrap:anywhere]">
          {displayOutcome}
        </h3>
        <Badge variant={confirmedThreat ? 'danger' : safeOutcome ? 'success' : 'warning'}>
          {displayRisk} risk
        </Badge>
        <Badge variant={hasLimitations ? 'warning' : 'neutral'}>
          {processingStatus
            ? formatAnalysisStatus(processingStatus, 'Status unavailable')
            : 'Status unavailable'}
        </Badge>
      </div>

      {category && category.trim() && category.trim().toLowerCase() !== 'unknown' && (
        <p className="break-words text-xs text-slate-300 [overflow-wrap:anywhere]">
          <span className="text-slate-500">{categoryLabel}: </span>{category}
        </p>
      )}

      {explanation && (
        <p className="break-words text-xs leading-relaxed text-slate-300 [overflow-wrap:anywhere]">
          {explanation}
        </p>
      )}

      {hasLimitations && (
        <div className="rounded-md border border-amber-500/25 bg-amber-500/[0.07] px-2.5 py-2">
          <p className="text-[11px] leading-relaxed text-amber-100">
            {incomplete
              ? 'Some analysis steps did not complete. Do not treat this content as cleared or safe.'
              : outcome === 'Unable to Determine'
                ? 'The saved assessment could not determine a safe result.'
                : !outcome
                  ? 'A validated assessment is unavailable. Do not treat this content as cleared or safe.'
                  : 'Review the recorded limitations before acting on this result.'}
          </p>
          {uniqueWarnings.length > 0 && (
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              <AnalysisWarningDetails
                label={`Analysis limitations (${uniqueWarnings.length})`}
                detail={uniqueWarnings.join('\n\n')}
                failed={warningFailed || processingKey === 'failed' || processingKey === 'timeout'}
              />
            </div>
          )}
        </div>
      )}

      <ConfidenceAssessmentSummary
        assessment={confidenceAssessment}
        outcome={outcome ?? undefined}
        compact={compact}
      />

      <div className="rounded-md border border-slate-700/50 bg-slate-950/40 px-2.5 py-2">
        <p className="text-[10px] font-semibold uppercase tracking-wide text-slate-500">Recommended action</p>
        <p className="mt-0.5 break-words text-xs text-slate-200 [overflow-wrap:anywhere]">{action}</p>
      </div>

      {reportId != null && (
        <Link
          to={`/reports/${reportId}`}
          className="inline-flex min-h-8 items-center rounded-md px-2 text-xs font-semibold text-teal-300 transition-colors hover:text-teal-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-teal-300"
        >
          View saved report
        </Link>
      )}
    </section>
  );
}
