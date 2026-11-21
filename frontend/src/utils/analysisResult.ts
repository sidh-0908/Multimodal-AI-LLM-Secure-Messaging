import type { AIAnalysis, AnalysisProgressJob, NormalizedEvidenceRecord } from '@/types';
import { isArchiveInspectionIncomplete } from '@/utils/analysisDisplay';

export interface ResultEvidence {
  id: string;
  source: string;
  text: string;
  kind: string;
  severity?: string;
  record: unknown;
}

const keyFor = (text: string) => text.trim().toLocaleLowerCase().replace(/\s+/g, ' ');
const severityOf = (item: object) => 'severity' in item && typeof item.severity === 'string' ? item.severity : undefined;
const record = (value: unknown): Record<string, unknown> => value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};

/** Completed document/PDF text and archive inspection can retain scoped coverage notes. */
export function hasCompletedDocumentScope(value: unknown): boolean {
  const analysis = record(value);
  const assessment = record(analysis.threat_assessment);
  const file = record(analysis.file_analysis);
  const content = record(file.content_extraction);
  const extraction = record(file.content_extraction_details ?? content.details ?? file.content_extraction);
  const model = record(analysis.llm_analysis);
  const coverageNotes = Array.isArray(extraction.coverage_notes) ? extraction.coverage_notes : [];
  const warnings = Array.isArray(analysis.processing_warnings) ? analysis.processing_warnings : [];
  const consistency = record(analysis.consistency_check);
  const threatActions: Record<string, string> = { Medium: 'Do Not Open Until Verified', High: 'Do Not Open', Critical: 'Do Not Open; Quarantine if supported' };
  const archive = file.category === 'archive';
  const archiveSecurity = record(file.security_analysis);
  const archiveCounts = ['regular_file_members_count', 'members_extracted_count', 'members_inspected_count']
    .map((field) => archiveSecurity[field]);
  const archiveComplete = !archive || (extraction.configured_inspection_complete === true
    && archiveSecurity.member_count_known === true
    // Presentation count fallbacks are insufficient to establish completed coverage.
    && archiveCounts.every((count) => typeof count === 'number' && Number.isInteger(count) && count >= 0)
    && archiveCounts.every((count) => count === archiveCounts[0])
    && ['members_incomplete_count', 'members_encrypted_count', 'members_unsupported_count',
      'members_skipped_count', 'members_failed_count'].every((field) => archiveSecurity[field] === 0)
    && !archiveSecurity.container_password_required && archiveSecurity.content_inspection !== 'metadata_only'
    && ['analysis_status', 'status'].every((field) => archiveSecurity[field] == null
      || ['analyzed', 'complete', 'completed'].includes(String(archiveSecurity[field])))
    && !isArchiveInspectionIncomplete(file));
  const cleanScope = archive ? 'inspected_archive_content' : 'inspected_document_content';
  const threatScope = archive ? 'observed_archive_content' : 'observed_document_content';
  const scopedOutcome = assessment.outcome === 'No Threat Detected' && assessment.risk_level === 'Low'
    && assessment.scope === cleanScope && assessment.recommended_action === 'Review Inspected Scope'
    || assessment.outcome === 'Threat Detected' && assessment.scope === threatScope
      && typeof assessment.risk_level === 'string' && Object.prototype.hasOwnProperty.call(threatActions, assessment.risk_level)
      && assessment.recommended_action === threatActions[assessment.risk_level];
  return scopedOutcome && assessment.attachment_safety === 'not_assessed'
    && ['completed', 'complete', 'completed_with_warnings'].includes(String(analysis.processing_status ?? analysis.analysis_status))
    && ['completed', 'complete', 'completed_with_warnings'].includes(String(assessment.analysis_status))
    && ['document', 'pdf', 'archive'].includes(String(file.category)) && file.analysis_status === 'analyzed'
    && archiveComplete
    && (file.content_extraction_status ?? extraction.status) === 'extracted'
    && extraction.configured_inspection_complete !== false
    && content.configured_inspection_complete !== false
    && (!extraction.status || extraction.status === 'extracted')
    && (!content.status || content.status === 'extracted')
    && (!extraction.text_extraction_status || extraction.text_extraction_status === 'extracted')
    && (!extraction.ocr_status || ['completed', 'not_applicable', 'not_required'].includes(String(extraction.ocr_status)))
    && !extraction.limitation && !content.limitation
    && !(Array.isArray(extraction.limitations) && extraction.limitations.length > 0)
    && extraction.character_truncated !== true && content.character_truncated !== true
    && (analysis.model_verification_status ?? model.model_verification_status) === 'verified'
    && (analysis.analysis_status === 'complete' || model.analysis_status === 'complete')
    && !analysis.technical_error && !file.error
    && !(Array.isArray(analysis.processing_errors) && analysis.processing_errors.length > 0)
    && !(Array.isArray(analysis.analysis_limitations) && analysis.analysis_limitations.length > 0)
    && consistency.is_consistent !== false
    && !(Array.isArray(consistency.warnings) && consistency.warnings.length > 0)
    && warnings.every((warning) => coverageNotes.includes(warning));
}

/** Prefer canonical findings, which already combine observations from several stages. */
export function getResultEvidence(analysis: AIAnalysis): ResultEvidence[] {
  const normalized = analysis.cross_verification?.normalized_evidence;
  const records: ResultEvidence[] = normalized !== undefined
    ? normalized.map((item: NormalizedEvidenceRecord) => ({
        id: item.id,
        source: item.source,
        text: item.matched_evidence,
        kind: item.kind,
        severity: severityOf(item),
        record: item,
      }))
    : (analysis.evidence_items?.length
        ? analysis.evidence_items
        : (analysis.evidence ?? []).map((text) => ({ source: 'Analysis evidence', text, kind: 'reported' })))
      .map((item) => ({ ...item, id: keyFor(item.text), severity: severityOf(item), record: item }));
  const seen = new Set<string>();
  return records.filter((item) => {
    if (!item.text?.trim()) return false;
    const identity = normalized !== undefined ? item.id || keyFor(item.text) : keyFor(item.text);
    if (seen.has(identity)) return false;
    seen.add(identity);
    return true;
  });
}

export function getResultState(analysis: AIAnalysis, job?: AnalysisProgressJob, fileLimited = false, refreshing = false) {
  const processing = String(analysis.processing_status ?? '').toLowerCase();
  const active = refreshing || Boolean(job && ['queued', 'running'].includes(job.status));
  // A terminal job can describe a failed model step while the stored pipeline
  // result is partial. Persisted processing status remains authoritative.
  const unsupported = processing === 'unsupported' || (!processing && job?.status === 'unsupported');
  const failed = ['failed', 'timeout'].includes(processing) || (!processing && (
    analysis.analysis_status === 'failed'
    || Boolean(job && ['failed', 'timeout', 'cancelled', 'deleted'].includes(job.status))
  ));
  const stages = active ? job?.stages ?? [] : analysis.processing_stages ?? job?.stages ?? [];
  const partial = fileLimited || ['partial', 'incomplete'].includes(processing)
    || (!processing && job?.status === 'partial') || stages.some((stage) => ['failed', 'unavailable', 'warning'].includes(stage.status));
  const outcome = analysis.threat_assessment?.outcome;
  const confirmedThreat = outcome === 'Threat Detected';
  const completed = ['completed', 'completed_with_warnings'].includes(processing);
  const warnings = processing === 'completed_with_warnings'
    || Boolean(analysis.processing_warnings?.length || analysis.analysis_limitations?.length || analysis.processing_errors?.length
      || analysis.consistency_check?.warnings?.length || analysis.technical_error);
  const scopedDocument = hasCompletedDocumentScope(analysis);
  const safe = outcome === 'No Threat Detected' && completed && !active && !partial && !failed && !unsupported && (!warnings || scopedDocument);
  const suspicious = confirmedThreat && /suspicious/i.test(analysis.threat_category ?? '')
    && !['High', 'Critical'].includes(analysis.threat_assessment?.risk_level ?? '');
  const tone = active ? 'progress' : confirmedThreat ? (suspicious ? 'suspicious' : 'threat')
    : unsupported ? 'unsupported' : failed ? 'failed' : safe ? 'safe' : partial ? 'partial' : 'uncertain';
  const headline = active ? 'Analysis In Progress'
    : confirmedThreat ? (suspicious ? 'Suspicious' : analysis.threat_category || 'Threat Detected')
      : !processing && job?.status === 'cancelled' ? 'Analysis Cancelled'
    : !processing && job?.status === 'deleted' ? 'Analysis Unavailable' : unsupported ? 'Unsupported File'
    : failed ? 'Analysis Failed' : safe ? 'No Threat Detected' : 'Unable to Determine';
  const badge = active ? (job?.status === 'queued' ? 'ANALYSIS QUEUED' : 'ANALYZING')
    : !processing && job?.status === 'cancelled' ? 'ANALYSIS CANCELLED' : !processing && job?.status === 'deleted' ? 'UNAVAILABLE'
    : unsupported ? 'UNSUPPORTED FILE' : failed ? 'ANALYSIS FAILED' : partial ? 'PARTIAL ANALYSIS'
      : processing === 'completed_with_warnings' ? 'COMPLETE WITH WARNINGS' : completed ? 'ANALYSIS COMPLETE' : 'STATUS UNAVAILABLE';
  const hasLimitation = scopedDocument || !safe && (!confirmedThreat || partial || failed || unsupported || warnings || !completed);
  const backendAction = analysis.threat_assessment?.recommended_action || analysis.recommended_action;
  const clearanceAction = /\bmay open\b|\bopen normally\b|\bno action required\b/i.test(backendAction ?? '');
  const action = active ? 'Wait for analysis' : hasLimitation && clearanceAction ? 'Do not open yet'
    : backendAction || (safe ? 'Review inspected scope' : suspicious ? 'Review before opening' : 'Do not open yet');
  const risk = active ? 'Pending' : analysis.threat_assessment?.risk_level || 'Undetermined';
  const status = active ? (job?.status === 'queued' ? 'queued' : 'running')
    : !processing && (job?.status === 'cancelled' || job?.status === 'deleted') ? job.status
      : unsupported ? 'unsupported' : failed ? 'failed' : partial ? 'partial'
    : processing || (completed ? 'completed' : undefined);
  return { active, unsupported, failed, partial, completed, safe, confirmedThreat, tone, headline, badge, hasLimitation, action, risk, status, stages };
}
