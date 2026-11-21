import type { ConfidenceAssessment, ThreatAssessment } from '@/types';
import { normalizeConfidenceAssessment } from '@/utils/confidence';
import { confidenceStrength } from '@/utils/confidence';
import ConfidenceIndicator from './ConfidenceIndicator';

interface ConfidenceAssessmentSummaryProps {
  assessment?: ConfidenceAssessment | null;
  outcome?: ThreatAssessment['outcome'];
  compact?: boolean;
}

export default function ConfidenceAssessmentSummary({
  assessment,
  outcome,
  compact = false,
}: ConfidenceAssessmentSummaryProps) {
  const confidence = normalizeConfidenceAssessment(assessment, outcome);

  return (
    <section
      aria-label="Confidence assessment"
      className={`rounded-md border border-slate-700/50 bg-slate-950/40 ${compact ? 'p-2' : 'p-3'}`}
    >
      <div className="confidence-summary-heading">
        <ConfidenceIndicator assessment={confidence} compact={compact} />
        <div className="confidence-indicator-copy"><h4 className="text-xs font-semibold uppercase tracking-wide text-slate-300">Confidence score</h4>
          <strong className="text-sm text-cyan-100">{confidenceStrength(confidence.score)}</strong>
          <small>Provisional methodology-based estimate</small></div>
      </div>
      <div className="confidence-evidence-quality mt-2"><span>Evidence count: {confidence.evidence_count}</span><span>Evidence quality: {confidence.evidence_quality}</span><span>Analysis completion: {confidence.analysis_completion_status?.replace(/_/g, ' ')}</span></div>
      <p className="mt-1 text-xs leading-relaxed text-slate-400">
        {confidence.explanation}
      </p>
      {!compact && <p className="confidence-provisional mt-2">{confidence.interpretation}</p>}
    </section>
  );
}
