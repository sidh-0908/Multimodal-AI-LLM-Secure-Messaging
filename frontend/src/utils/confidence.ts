import type { ConfidenceAssessment, ConfidenceScoreFields, ThreatAssessment } from '@/types';

export const CONFIDENCE_METHOD = 'evidence_weighted_classification_v3';
export const CONFIDENCE_INTERPRETATION = 'Provisional methodology-based estimate of support for the classification. It is not a statistically calibrated probability or proof that content is safe or malicious.';
const unavailableExplanation = 'Current evidence support unavailable; historical score not recorded. 0% indicates no available support for the displayed classification, not a finding that the content is safe.';

export const INSUFFICIENT_CONFIDENCE_ASSESSMENT: ConfidenceAssessment = {
  score: 0,
  display: '0%',
  status: 'scored',
  method: CONFIDENCE_METHOD,
  calibration_status: 'provisional_methodology_based',
  explanation: unavailableExplanation,
  evidence_count: 0,
  evidence_quality: 'Unavailable',
  analysis_completion_status: 'Not recorded',
  components: {},
  criteria: {
    direct_deterministic_support: false,
    independent_cross_source_corroboration: false,
    direct_finding_count: 0,
    independent_source_count: 0,
    cross_source_match_count: 0,
  },
  interpretation: CONFIDENCE_INTERPRETATION,
};

/** Display authoritative scores; an invalid/legacy payload never invents support. */
export function normalizeConfidenceAssessment(
  value: ConfidenceAssessment | null | undefined,
  _outcome?: ThreatAssessment['outcome'] | null,
  aliases?: ConfidenceScoreFields | null,
): ConfidenceAssessment {
  void _outcome; // The backend owns classification; presentation never changes it.
  const candidate = value ?? (aliases ? {
    score: aliases.confidence_score,
    method: aliases.confidence_method,
    explanation: aliases.confidence_explanation,
    calibration_status: aliases.confidence_calibration_status,
    components: aliases.confidence_components,
  } : undefined);
  const valid = candidate?.method === CONFIDENCE_METHOD
    && typeof candidate.score === 'number' && Number.isFinite(candidate.score)
    && candidate.score >= 0 && candidate.score <= 100;
  if (!valid) {
    return {
      ...INSUFFICIENT_CONFIDENCE_ASSESSMENT,
      criteria: value?.criteria ?? INSUFFICIENT_CONFIDENCE_ASSESSMENT.criteria,
      explanation: value?.score != null || aliases?.confidence_score != null
        ? `A prior or invalid confidence value cannot be used by the current scoring method. ${unavailableExplanation}`
        : unavailableExplanation,
    };
  }
  const confidence = candidate as Partial<ConfidenceAssessment> & { score: number };
  const text = (item: unknown, fallback: string) => typeof item === 'string' && item.trim() ? item.trim() : fallback;
  const count = confidence.evidence_count ?? confidence.criteria?.direct_finding_count;
  return {
    ...INSUFFICIENT_CONFIDENCE_ASSESSMENT,
    ...confidence,
    score: confidence.score,
    display: `${confidence.score}%`,
    status: 'scored',
    method: CONFIDENCE_METHOD,
    calibration_status: 'provisional_methodology_based',
    evidence_count: typeof count === 'number' && Number.isInteger(count) && count >= 0 ? count : 0,
    criteria: { ...INSUFFICIENT_CONFIDENCE_ASSESSMENT.criteria, ...confidence.criteria },
    components: confidence.components && typeof confidence.components === 'object' && !Array.isArray(confidence.components) ? confidence.components : {},
    evidence_quality: text(confidence.evidence_quality, 'Not recorded'),
    analysis_completion_status: text(confidence.analysis_completion_status, 'Not recorded'),
    explanation: text(confidence.explanation, 'The backend returned a numerical score without a detailed explanation. Treat it as a provisional estimate and review the recorded evidence.'),
    interpretation: CONFIDENCE_INTERPRETATION,
  };
}

export function confidenceStrength(score: number): string {
  return score >= 80 ? 'High classification confidence' : score >= 50
    ? 'Moderate classification confidence' : 'Low classification confidence';
}
