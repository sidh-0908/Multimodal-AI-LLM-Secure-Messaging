import type { ConfidenceAssessment } from '@/types';
import { confidenceStrength, normalizeConfidenceAssessment } from '@/utils/confidence';
import './confidence-indicator.css';

export default function ConfidenceIndicator({ assessment, compact = false }: {
  assessment?: ConfidenceAssessment | null;
  compact?: boolean;
}) {
  const confidence = normalizeConfidenceAssessment(assessment);
  return <div className={`confidence-indicator${compact ? ' confidence-indicator--compact' : ''}`}
    role="img" aria-label={`Confidence score: ${confidence.score}%. ${confidenceStrength(confidence.score)}. Provisional methodology-based estimate.`}>
    <svg className="confidence-indicator-ring" viewBox="0 0 100 100" aria-hidden="true">
      <circle className="confidence-indicator-track" cx="50" cy="50" r="43" />
      <circle className="confidence-indicator-value" cx="50" cy="50" r="43" pathLength="100"
        strokeDasharray="100 100" strokeDashoffset={100 - confidence.score} transform="rotate(-90 50 50)" />
    </svg>
    <span aria-hidden="true">{confidence.score}%</span>
  </div>;
}
