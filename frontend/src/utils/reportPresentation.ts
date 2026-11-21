import type { AIAnalysis, ConfidenceAssessment, SecurityReport, ThreatAssessment } from '@/types';
import { normalizeConfidenceAssessment } from '@/utils/confidence';
import { getArchiveAssessmentExplanation, isArchiveInspectionIncomplete } from '@/utils/analysisDisplay';
import { getResultEvidence, hasCompletedDocumentScope, type ResultEvidence } from '@/utils/analysisResult';
import { redactDiagnosticText } from '@/utils/diagnostics';

export const asReportRecord = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
const text = (value: unknown) => typeof value === 'string' ? value.trim() : '';
const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && !!item.trim()) : [];

/** Preserve saved descriptions and source labels across historical match formats. */
export function formatReportCrossMatches(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => {
    if (typeof item === 'string') return item.trim();
    const match = asReportRecord(item);
    const sources = [text(match.source_a), text(match.source_b)].filter(Boolean).join(' / ');
    return [text(match.description), sources, text(match.match_type).replace(/_/g, ' ')].filter(Boolean).join(' · ');
  }).filter(Boolean);
}

export interface ReportPresentation {
  outcome: ThreatAssessment['outcome'];
  tone: 'threat' | 'safe' | 'undetermined';
  status: string;
  risk: string;
  category: string;
  explanation: string;
  action: string;
  confidence: ConfidenceAssessment;
  metadata: Record<string, unknown>;
  file: Record<string, unknown>;
  evidence: ResultEvidence[];
  content: string;
  warnings: string[];
  incomplete: boolean;
  filename: string;
}

/** One presentation contract for saved report cards, details, search and filters. */
export function getReportPresentation(report: SecurityReport): ReportPresentation {
  const saved = report.analysis_result;
  const metadata = { ...asReportRecord(saved?.report_metadata), ...asReportRecord(report.report_metadata) };
  const file = asReportRecord(saved?.file_analysis);
  const fileInfo = asReportRecord(file.file_info);
  const savedEvidence = asReportRecord(asReportRecord(saved).evidence);
  const security = asReportRecord(file.security_analysis);
  const extraction = asReportRecord(file.content_extraction);
  const assessment = report.threat_assessment ?? saved?.threat_assessment;
  const status = text(report.analysis_status ?? saved?.analysis_status).toLowerCase() || 'unavailable';
  const fileLimited = /partial|unsupported|failed|incomplete|unknown|warning|timeout/i.test(`${text(file.analysis_status)} ${text(security.status)} ${text(extraction.status)}`)
    || isArchiveInspectionIncomplete(file);
  const warnings = [
    ...strings(report.processing_warnings), ...strings(report.analysis_limitations),
    ...strings(saved?.processing_warnings), ...strings(saved?.analysis_limitations), ...strings(saved?.processing_errors),
    ...strings(asReportRecord(saved?.consistency_check).warnings),
    text(file.error), fileLimited ? text(extraction.limitation) : '', fileLimited ? text(security.message) : '',
    text(asReportRecord(saved).technical_error),
  ].filter(Boolean).map((warning) => redactDiagnosticText(warning.trim()))
    .filter((warning, index, items) => items.findIndex((candidate) => candidate.toLocaleLowerCase() === warning.toLocaleLowerCase()) === index);
  const scopedDocument = hasCompletedDocumentScope({ ...saved, threat_assessment: assessment, analysis_status: status,
    processing_warnings: [...strings(report.processing_warnings), ...strings(saved?.processing_warnings)],
    analysis_limitations: [...strings(report.analysis_limitations), ...strings(saved?.analysis_limitations)] });
  const incomplete = (!['completed', 'complete'].includes(status) || warnings.length > 0) && !scopedDocument || fileLimited;
  // A saved threat may survive partial inspection; clearance requires complete inspection.
  const outcome = assessment?.outcome === 'Threat Detected' ? 'Threat Detected'
    : assessment?.outcome === 'No Threat Detected' && !incomplete ? 'No Threat Detected' : 'Unable to Determine';
  const risk = outcome === 'Unable to Determine' ? 'Undetermined' : assessment?.risk_level || 'Undetermined';
  const category = outcome === 'Threat Detected' ? text(report.threat_category) || text(asReportRecord(saved?.llm_analysis).threat_category) : '';
  const backendAction = text(assessment?.recommended_action ?? report.recommended_action);
  const action = (outcome === 'Unable to Determine' || incomplete) && /may open|open normally|no action required/i.test(backendAction)
    ? 'Do Not Open Until Verified' : backendAction || (outcome === 'No Threat Detected' ? 'Review Inspected Scope'
      : outcome === 'Unable to Determine' ? 'Do Not Open Until Verified' : 'Do Not Open');
  const confidence = normalizeConfidenceAssessment(report.confidence_assessment ?? saved?.confidence_assessment ?? metadata.confidence_assessment as ConfidenceAssessment | undefined, outcome, report.confidence_score !== undefined ? report : saved);
  const evidenceAnalysis: AIAnalysis = {
    cross_verification: saved?.cross_verification ?? savedEvidence.cross_verification as AIAnalysis['cross_verification'],
    evidence_items: Array.isArray(saved?.llm_analysis?.evidence_items) ? saved.llm_analysis.evidence_items : undefined,
    evidence: Array.isArray(report.evidence) ? report.evidence.filter((value): value is string => typeof value === 'string') : [],
  };
  const evidence = getResultEvidence(evidenceAnalysis);
  return {
    outcome, tone: outcome === 'Threat Detected' ? 'threat' : outcome === 'No Threat Detected' ? 'safe' : 'undetermined',
    status, risk, category, action, confidence, metadata, file, evidence, warnings, incomplete,
    content: text(report.content_analyzed) || text(extraction.extracted_text) || text(extraction.text) || text(file.extracted_text)
      || text(asReportRecord(asReportRecord(saved).extracted_evidence).extracted_text)
      || ['message_text', 'image_text', 'pdf_text', 'document_text', 'spreadsheet_text', 'presentation_text'].map((key) => text(savedEvidence[key])).filter(Boolean).join('\n\n'),
    filename: text(metadata.filename) || text(fileInfo.filename) || text(file.filename) || text(file.file_name),
    explanation: getArchiveAssessmentExplanation(text(assessment && asReportRecord(assessment).explanation) || report.explanation
      || text(asReportRecord(saved?.llm_analysis).explanation), file, outcome)
      || 'The saved report does not include an assessment explanation. Review its evidence and inspection status.',
  };
}

/** SQLite report timestamps without a zone are stored in Asia/Kolkata. */
export function formatReportTimestamp(date?: string, time?: string): string {
  if (!date) return 'Unavailable';
  let value = time ? `${date.split(/[T ]/)[0]}T${time}` : date.trim().replace(' ', 'T');
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) value += 'T00:00:00';
  if (!/(?:Z|[+-]\d{2}:?\d{2})$/i.test(value)) value += '+05:30';
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return 'Unavailable';
  return new Intl.DateTimeFormat('en-IN', { timeZone: 'Asia/Kolkata', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: true }).format(parsed) + ' IST';
}

/** SQLite CURRENT_TIMESTAMP stores report creation in UTC, unlike analysis times. */
export function formatReportCreatedAt(value?: string): string {
  if (!value) return 'Unavailable';
  const normalized = value.trim().replace(' ', 'T');
  return formatReportTimestamp(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(normalized) ? normalized : `${normalized}Z`);
}
