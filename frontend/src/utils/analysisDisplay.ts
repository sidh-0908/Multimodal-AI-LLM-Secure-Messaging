type AnalysisLimitationState = {
  analysisPending: boolean;
  fileInspectionLimited: boolean;
  processingWarnings: boolean;
  resultUnavailable: boolean;
};

const ANALYSIS_STATUS_LABELS: Record<string, string> = {
  complete: 'Complete',
  completed: 'Complete',
  completed_with_warnings: 'Complete with warnings',
  partial: 'Partially Analyzed',
  unsupported: 'Unsupported',
  unsupported_or_corrupt: 'Unsupported',
  failed: 'Failed',
  timeout: 'Failed',
  incomplete: 'Failed',
  cancelled: 'Cancelled',
  deleted: 'Deleted',
  queued: 'Queued',
  running: 'Running',
  pending: 'Pending',
};

export function formatAnalysisStatus(value: unknown, fallback = 'Status unavailable'): string {
  const normalized = String(value ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (!normalized) return fallback;
  return ANALYSIS_STATUS_LABELS[normalized]
    ?? normalized.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
}

export function getAnalysisLimitationMessage({
  analysisPending,
  fileInspectionLimited,
  processingWarnings,
  resultUnavailable,
}: AnalysisLimitationState): string {
  if (analysisPending && fileInspectionLimited) {
    return 'Some attachment content could not be inspected. Do not treat it as cleared or safe.';
  }
  if (analysisPending) {
    return 'The security assessment did not complete. Do not treat this content as cleared or safe.';
  }
  if (fileInspectionLimited) {
    return 'Some attachment content could not be inspected. Do not treat it as cleared or safe.';
  }
  if (processingWarnings) {
    return 'One or more checks need review. See the explanation and analysis details.';
  }
  if (resultUnavailable) {
    return 'The backend did not provide a usable threat result. This does not establish that the content is safe.';
  }
  return 'The assessment needs review before treating the content as trustworthy.';
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function normalizeAttachmentExplanation(
  explanation: unknown,
  limitation: unknown,
): string {
  let text = String(explanation ?? '').trim();
  const detail = String(limitation ?? '').trim();
  if (!text) return '';

  if (detail) {
    const detailPattern = detail
      .split(/\s+/)
      .map(escapeRegExp)
      .join('\\s+');
    text = text.replace(new RegExp(detailPattern, 'ig'), ' ');
  }

  const archiveLimitation = /(?:\b(?:archive|zip|rar|7z|attachment|file|members?)\b.{0,180}\b(?:inspection|inspected|incomplete|encrypted|skipped|uninspected|not safe|not fully safe|not cleared|not fully analyzed|not fully inspected)\b)|(?:\b(?:inspection|inspected|analysis)\b.{0,180}\b(?:archive|attachment|member|incomplete|encrypted|skipped|not safe|not fully safe|not cleared|not fully|limited evidence)\b)|\b(?:do not treat|not cleared|does not establish)\b.{0,60}\bsafe\b/i;
  const sentences = text.match(/[^.!?]+[.!?]+(?:\s|$)|[^.!?]+$/g) ?? [text];
  const seen = new Set<string>();
  const retained = sentences
    .map((sentence) => sentence.trim())
    .filter((sentence) => sentence && !archiveLimitation.test(sentence))
    .filter((sentence) => {
      const key = sentence.toLocaleLowerCase().replace(/\s+/g, ' ');
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

  return retained.join(' ')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\s+([,.])/g, '$1')
    .trim();
}

export interface ArchiveInspectionStats {
  format: string;
  entries: number | null;
  directories: number | null;
  fileMembers: number | null;
  supported: number | null;
  extracted: number | null;
  inspected: number | null;
  encrypted: number | null;
  unsupported: number | null;
  skipped: number | null;
  failed: number | null;
  incomplete: number | null;
  bytesInspected: number | null;
  bytesAvailable: number | null;
  bytesExpanded: number | null;
}

function readRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

export function formatStaticIndicator(value: unknown): string {
  if (typeof value === 'string') return value.trim();
  const finding = readRecord(value);
  if (!finding) return '';

  const rawType = String(finding.indicator_type ?? finding.indicator ?? '').trim();
  const indicatorType = rawType.replace(/_/g, ' ');
  const source = String(finding.source ?? '').trim().replace(/_/g, ' ');
  const matchedEvidence = String(finding.matched_evidence ?? '').trim();
  const explanation = String(finding.explanation ?? '').trim();
  const label = indicatorType || 'Static indicator';
  return [
    label,
    source ? `Source: ${source}` : '',
    matchedEvidence ? `Evidence: ${matchedEvidence}` : '',
    explanation,
  ].filter(Boolean).join(' — ');
}

export function formatStaticIndicatorList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.map(formatStaticIndicator).filter(Boolean)
    : [];
}

/** Read persisted member results; opening a report must never rerun inspection. */
export function getSavedMemberInspection(value: unknown) {
  const node = readRecord(value) ?? {};
  const extraction = readRecord(node.content_extraction) ?? {};
  const details = readRecord(node.content_extraction_details) ?? readRecord(extraction.details) ?? {};
  const fields: Array<{ label: string; value: string }> = [];
  const addField = (label: string, entry: unknown, status = false) => {
    if (typeof entry === 'boolean') fields.push({ label, value: entry ? 'Yes' : 'No' });
    else if (typeof entry === 'number' && Number.isFinite(entry)) fields.push({ label, value: entry.toLocaleString() });
    else if (typeof entry === 'string' && entry.trim()) fields.push({ label,
      value: status ? formatAnalysisStatus(entry) : entry.replace(/_/g, ' ') });
  };
  addField('Text extraction status', extraction.status ?? node.content_extraction_status ?? details.text_extraction_status ?? details.status, true);
  addField('Inspection scope', details.inspection_scope ?? extraction.inspection_scope);
  addField('Configured inspection complete', details.configured_inspection_complete ?? extraction.configured_inspection_complete);
  addField('Image OCR status', details.ocr_status ?? extraction.ocr_status, true);
  addField('Characters retained', extraction.characters_retained);
  addField('Bytes not inspected', extraction.omitted_bytes);
  const coverageNotes = [...(Array.isArray(details.coverage_notes) ? details.coverage_notes : []),
    ...(Array.isArray(extraction.coverage_notes) ? extraction.coverage_notes : [])]
    .filter((entry): entry is string => typeof entry === 'string' && Boolean(entry.trim()))
    .filter((entry, index, entries) => entries.indexOf(entry) === index);
  const text = [node.extracted_text, extraction.extracted_text, extraction.text]
    .find((entry): entry is string => typeof entry === 'string' && Boolean(entry.trim())) ?? '';
  const cross = readRecord(node.cross_verification);
  const canonical = Array.isArray(cross?.normalized_evidence) ? cross.normalized_evidence
    : Array.isArray(node.normalized_findings) ? node.normalized_findings : null;
  const seen = new Set<string>();
  const findings = canonical?.map(readRecord).filter((entry): entry is Record<string, unknown> => Boolean(entry))
    .filter((entry) => {
      const id = String(entry.id ?? `${entry.kind}:${entry.matched_evidence}`);
      if (seen.has(id)) return false;
      seen.add(id);
      return true;
    }).map((entry) => ({
      id: String(entry.id ?? ''), kind: String(entry.kind ?? '').replace(/_/g, ' '),
      text: String(entry.matched_evidence ?? ''), location: String(entry.source_location ?? entry.archive_member ?? ''),
      explanation: String(entry.explanation ?? ''),
    })) ?? null;
  return { fields, text, coverageNotes, findings };
}

function readCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? value
    : null;
}

export function getArchiveInspectionStats(fileAnalysis: unknown): ArchiveInspectionStats | null {
  const file = readRecord(fileAnalysis);
  const security = readRecord(file?.security_analysis);
  const accounting = readRecord(security?.archive_accounting);
  if (!file || !security || (
    file.category !== 'archive' &&
    typeof security.archive_format !== 'string' &&
    !accounting
  )) return null;

  return {
    format: String(security.archive_format ?? security.analysis_type ?? 'Archive'),
    entries: readCount(security.archive_entry_count ?? security.member_count),
    directories: readCount(security.directory_count),
    fileMembers: readCount(security.regular_file_members_count ?? security.members_discovered_count),
    supported: readCount(security.members_supported_count),
    extracted: readCount(security.members_extracted_count),
    inspected: readCount(security.members_inspected_count),
    encrypted: readCount(security.members_encrypted_count ?? accounting?.encrypted),
    unsupported: readCount(security.members_unsupported_count ?? accounting?.unsupported),
    skipped: readCount(accounting?.skipped ?? security.members_skipped_count),
    failed: readCount(security.members_failed_count ?? accounting?.failed),
    incomplete: readCount(security.members_incomplete_count),
    bytesInspected: readCount(security.total_uncompressed_bytes_inspected),
    bytesAvailable: readCount(security.total_uncompressed_bytes_available),
    bytesExpanded: readCount(security.total_expanded_bytes),
  };
}

export function isArchiveInspectionIncomplete(fileAnalysis: unknown): boolean {
  const file = readRecord(fileAnalysis);
  const stats = getArchiveInspectionStats(fileAnalysis);
  if (!file || !stats) return false;
  const security = readRecord(file.security_analysis);
  if (security?.member_count_known === false || security?.container_password_required === true
    || security?.content_inspection === 'metadata_only') return true;
  const inspectionStatuses = [file.analysis_status, security?.analysis_status, security?.status].join(' ');
  if (/partial|unsupported|failed|timeout|incomplete|encrypted|unknown|warning/i.test(inspectionStatuses)) return true;
  if ([stats.incomplete, stats.encrypted, stats.unsupported, stats.skipped, stats.failed].some((value) => value !== null && value > 0)) {
    return true;
  }
  return stats.fileMembers !== null && [stats.inspected, stats.extracted]
    .some((count) => count !== null && count < stats.fileMembers!);
}

export function getArchiveAssessmentExplanation(
  explanation: unknown,
  fileAnalysis: unknown,
  outcome?: string,
): string {
  const stats = getArchiveInspectionStats(fileAnalysis);
  if (isArchiveInspectionIncomplete(fileAnalysis)) {
    // Partial coverage prevents clearance, but it does not erase supported
    // findings in the inspected members or their saved scope limitations.
    if (outcome === 'Threat Detected') {
      const savedExplanation = String(explanation ?? '').trim();
      return savedExplanation && !isArchiveClearanceClaim(savedExplanation)
        ? savedExplanation
        : 'Threat indicators were detected in the inspected content. Some archive content was not inspected; attachment safety has not been established.';
    }
    return 'The inspected evidence does not support a settled threat assessment.';
  }
  const file = readRecord(fileAnalysis);
  const security = readRecord(file?.security_analysis);
  return normalizeAttachmentExplanation(
    explanation,
    stats ? security?.message : undefined,
  ) || (stats ? 'The available evidence does not establish a threat.' : '');
}

export function isArchiveClearanceClaim(value: unknown): boolean {
  const text = String(value ?? '');
  return /\b(?:safe|benign|harmless|clean|low risk|no threats?|no malicious activity|no malware)\b/i.test(text)
    && !/\b(?:not safe|unsafe|not cleared as safe|does not establish .*safe|do not treat .*safe)\b/i.test(text);
}

const ARCHIVE_SUMMARY_FIELDS = new Set([
  'message',
  'archive_entry_count',
  'member_count',
  'directory_count',
  'regular_file_members_count',
  'members_discovered_count',
  'members_inspected_count',
  'members_supported_count',
  'members_extracted_count',
  'members_incomplete_count',
  'members_encrypted_count',
  'members_skipped_count',
  'members_failed_count',
  'members_partial_count',
  'members_unsupported_count',
  'members_not_inspected_due_to_deadline_or_limit_count',
  'total_uncompressed_bytes_available',
  'total_uncompressed_bytes_inspected',
  'total_expanded_bytes',
  'archive_accounting',
  'content_inspection',
]);

export function omitArchiveSummaryForDisplay(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(omitArchiveSummaryForDisplay);
  const record = readRecord(value);
  if (!record) return value;

  const security = readRecord(record.security_analysis);
  const isArchive = record.category === 'archive' || Boolean(
    security && (security.archive_accounting || security.archive_format),
  );
  const result: Record<string, unknown> = { ...record };
  if (security) {
    const cleanedSecurity: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(security)) {
      if (isArchive && ARCHIVE_SUMMARY_FIELDS.has(key)) continue;
      cleanedSecurity[key] = key === 'members_analyzed'
        ? omitArchiveSummaryForDisplay(entry)
        : entry;
    }
    result.security_analysis = cleanedSecurity;
  }
  if (Array.isArray(record.members_analyzed)) {
    result.members_analyzed = omitArchiveSummaryForDisplay(record.members_analyzed);
  }
  return result;
}

export function normalizeAnalysisFailureMessage(value: unknown): string {
  let text = String(value ?? '').trim();
  if (!text) return '';

  text = text.replace(
    /\s*Attachment inspection was incomplete:\s*[\s\S]*?(?=This does not establish that the attachment is safe\.)/gi,
    '',
  );

  let keptSafetyNote = false;
  text = text.replace(/This does not establish that the attachment is safe\./gi, (note) => {
    if (keptSafetyNote) return '';
    keptSafetyNote = true;
    return note;
  });

  return text
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\s+([,.])/g, '$1')
    .trim();
}
