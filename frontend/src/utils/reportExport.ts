import type { SecurityReport } from '@/types';
import { redactDiagnosticText } from '@/utils/diagnostics';
import { formatReportCrossMatches, formatReportTimestamp, getReportPresentation } from '@/utils/reportPresentation';
import {
  getArchiveInspectionStats,
  getSavedMemberInspection,
  isArchiveInspectionIncomplete,
  formatAnalysisStatus,
  formatStaticIndicatorList,
  normalizeAttachmentExplanation,
} from '@/utils/analysisDisplay';
function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

export function buildReportHtml(report: SecurityReport): string {
  const view = getReportPresentation(report);
  const metadata = view.metadata;
  const analysis = asRecord(report.analysis_result);
  const llm = asRecord(analysis.llm_analysis);
  const fileAnalysis = asRecord(analysis.file_analysis);
  const fileInfo = asRecord(fileAnalysis.file_info);
  const contentExtraction = asRecord(fileAnalysis.content_extraction);
  const extractionDetails = asRecord(fileAnalysis.content_extraction_details);
  const security = asRecord(fileAnalysis.security_analysis);
  const crossVerification = asRecord(analysis.cross_verification ?? asRecord(analysis.evidence).cross_verification);
  const seenEvidence = new Set<string>();
  const normalizedEvidence = Array.isArray(crossVerification.normalized_evidence)
    ? crossVerification.normalized_evidence.map(asRecord).filter((item) => {
      const identity = String(item.id ?? '').trim() || `${item.kind}:${item.matched_evidence}`;
      if (seenEvidence.has(identity)) return false;
      seenEvidence.add(identity);
      return true;
    })
    : [];
  const crossMatches = formatReportCrossMatches(crossVerification.cross_evidence_matches);
  const archiveStats = getArchiveInspectionStats(fileAnalysis);
  const analysisBudget = asRecord(metadata.analysis_budget ?? analysis.analysis_budget);
  const assessment = report.threat_assessment ?? report.analysis_result?.threat_assessment;
  const modelCategory = String(
    llm.model_threat_category ?? metadata.model_threat_category ?? '',
  );
  const confidenceAssessment = view.confidence;
  const confidenceScore = confidenceAssessment.display;
  const confidenceExplanation = confidenceAssessment.explanation;
  const reportExplanation = view.explanation;
  const archiveLimited = isArchiveInspectionIncomplete(fileAnalysis);
  const findings = normalizedEvidence.length > 0
    ? []
    : [
        ...(Array.isArray(analysis.deterministic_findings) ? analysis.deterministic_findings : []),
        ...(Array.isArray(llm.evidence) ? llm.evidence : []),
        ...formatStaticIndicatorList(security.suspicious_indicators),
      ].map((item) => normalizeAttachmentExplanation(
        String(item),
        archiveStats ? security.message : undefined,
      )).filter(Boolean).filter((item, index, items) =>
        items.findIndex((candidate) => candidate.toLocaleLowerCase() === item.toLocaleLowerCase()) === index,
      );
  const evidenceItems = Array.isArray(report.evidence)
    ? report.evidence.map(String)
    : report.evidence && typeof report.evidence === 'object'
      ? [JSON.stringify(report.evidence, null, 2)]
      : [];
  const fileInspectionLimited = /partial|unsupported|unknown|failed|timeout|incomplete|warning/i.test(
    `${String(fileAnalysis.analysis_status ?? '')} ${String(security.status ?? '')}`,
  );
  const limitations = [
    ...view.warnings,
    ...(report.analysis_limitations ?? []),
    ...(report.processing_warnings ?? []),
    ...(Array.isArray(analysis.analysis_limitations) ? analysis.analysis_limitations : []),
    ...(Array.isArray(analysis.processing_errors) ? analysis.processing_errors : []),
    ...(Array.isArray(analysis.processing_warnings) ? analysis.processing_warnings : []),
    ...(Array.isArray(asRecord(analysis.consistency_check).warnings)
      ? asRecord(analysis.consistency_check).warnings as unknown[]
      : []),
    fileAnalysis.error,
    fileInspectionLimited || archiveLimited ? security.message : undefined,
    analysis.technical_error,
    asRecord(analysis.llm_analysis).technical_error,
  ].filter((item): item is string => typeof item === 'string' && Boolean(item.trim()))
    .map((item) => redactDiagnosticText(item.trim()))
    .filter((item, index, items) => items.findIndex((candidate) => candidate.toLocaleLowerCase() === item.toLocaleLowerCase()) === index);
  if (archiveLimited) limitations.unshift('Some attachment content could not be inspected. Do not treat it as cleared or safe.');
  else if (view.incomplete) limitations.unshift('Some analysis steps or attachment content could not be fully inspected. Do not treat this content as cleared or safe.');
  const archiveDetails = archiveStats ? [
    `Format: ${archiveStats.format}`,
    `Entries: ${archiveStats.entries ?? 'Unavailable'}`,
    `Directories: ${archiveStats.directories ?? 'Unavailable'}`,
    `File members: ${archiveStats.fileMembers ?? 'Unavailable'}`,
    `Supported: ${archiveStats.supported ?? 'Unavailable'}`,
    `Extracted: ${archiveStats.extracted ?? 'Unavailable'}`,
    `Inspected: ${archiveStats.inspected ?? 'Unavailable'} / ${archiveStats.fileMembers ?? 'Unavailable'}`,
    `Encrypted: ${archiveStats.encrypted ?? 'Unavailable'}`,
    `Unsupported: ${archiveStats.unsupported ?? 'Unavailable'}`,
    `Skipped: ${archiveStats.skipped ?? 'Unavailable'}`,
    `Failed: ${archiveStats.failed ?? 'Unavailable'}`,
    `Incomplete: ${archiveStats.incomplete ?? 'Unavailable'}`,
    `Uncompressed bytes: ${archiveStats.bytesInspected ?? 'Unavailable'} / ${archiveStats.bytesAvailable ?? 'Unavailable'}`,
    `Expanded bytes: ${archiveStats.bytesExpanded ?? 'Unavailable'}`,
  ] : [];
  const textCoverage = [
    typeof extractionDetails.inspection_scope === 'string'
      ? `Inspection scope: ${extractionDetails.inspection_scope.replace(/_/g, ' ')}` : '',
    typeof extractionDetails.ocr_status === 'string'
      ? `Embedded-image OCR: ${extractionDetails.ocr_status}` : '',
    ...(Array.isArray(extractionDetails.coverage_notes) ? extractionDetails.coverage_notes.filter((note): note is string => typeof note === 'string') : []),
    typeof contentExtraction.status === 'string'
      ? `Text extraction status: ${contentExtraction.status}`
      : '',
    typeof contentExtraction.bytes_inspected === 'number'
      ? `Input bytes inspected: ${contentExtraction.bytes_inspected.toLocaleString()} / ${typeof contentExtraction.source_size_bytes === 'number' ? contentExtraction.source_size_bytes.toLocaleString() : 'Unavailable'}`
      : '',
    typeof contentExtraction.characters_inspected === 'number'
      ? `Decoded characters scanned: ${contentExtraction.characters_inspected.toLocaleString()}`
      : '',
    typeof contentExtraction.characters_retained === 'number'
      ? `Characters retained for downstream analysis: ${contentExtraction.characters_retained.toLocaleString()}`
      : '',
    typeof contentExtraction.omitted_bytes === 'number'
      ? `Bytes not inspected: ${contentExtraction.omitted_bytes.toLocaleString()}`
      : '',
    typeof contentExtraction.chunks_processed === 'number'
      ? `Text chunks processed: ${contentExtraction.chunks_processed.toLocaleString()}`
      : '',
    typeof contentExtraction.stop_reason === 'string'
      ? `Stop reason: ${contentExtraction.stop_reason}`
      : '',
    typeof contentExtraction.limitation === 'string'
      ? `Limitation: ${contentExtraction.limitation}`
      : '',
  ].filter(Boolean);
  const treeLines = collectTreeLines(fileAnalysis);
  const evidenceProvenance = normalizedEvidence.map((item) => {
    const provenance = Array.isArray(item.provenance)
      ? item.provenance.map(asRecord)
      : [];
    const sources = (provenance.length ? provenance : [item]).map((source) =>
      `${String(source.source ?? item.source ?? 'Unavailable')} via ${String(source.extraction_method ?? item.extraction_method ?? 'Unavailable')}`,
    );
    const scope = String(item.observation_scope ?? '');
    return `${String(item.id)} | ${String(item.kind)} | ${[...new Set(sources)].join('; ')}${scope ? ` | scope: ${scope}` : ''} | ${String(item.matched_evidence ?? '')}${item.explanation ? ` | ${String(item.explanation)}` : ''}`;
  });
  const escape = escapeHtml;
  const list = (items: string[]) => items.length
    ? `<ul>${items.map((item) => `<li>${escape(item)}</li>`).join('')}</ul>`
    : '<p>None recorded.</p>';
  const title = `SecureChat security report ${report.report_id}`;
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escape(title)}</title><style>
body{font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:#172033;max-width:900px;margin:36px auto;padding:0 24px}
h1,h2{line-height:1.2;color:#10233f}h1{font-size:28px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid #d8e0e8;padding-bottom:8px}
.summary{border:1px solid #cbd5e1;border-radius:12px;background:#f6f9fc;padding:18px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.label{color:#64748b;font-size:12px;text-transform:uppercase;letter-spacing:.04em}.value{font-weight:600;overflow-wrap:anywhere}.confidence-score{display:grid;place-items:center;width:84px;height:84px;border:5px solid #09b6d2;border-radius:50%;background:#e4faff;color:#074c6b;font-size:24px;font-weight:750}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f6f9fc;padding:12px;border-radius:8px}
li{margin:5px 0;white-space:pre-wrap;overflow-wrap:anywhere}footer{margin-top:36px;color:#64748b;font-size:12px}@media print{body{margin:0;max-width:none}.summary{break-inside:avoid}}
</style></head><body>
<h1>Security analysis report #${escape(report.report_id)}</h1>
<div class="summary"><div class="grid">
<div><div class="label">Assessment</div><div class="value">${escape(view.outcome)}</div></div>
<div><div class="label">Risk level</div><div class="value">${escape(view.risk)}</div></div>
${!assessment && isDisplayableCategory(report.threat_category) ? `<div><div class="label">Saved category (not validated)</div><div class="value">${escape(report.threat_category)}</div></div>` : ''}
${assessment?.outcome === 'Unable to Determine' && isDisplayableCategory(modelCategory) ? `<div><div class="label">Model category (preliminary)</div><div class="value">${escape(modelCategory)}</div></div>` : ''}
<div><div class="label">Confidence score</div><div class="confidence-score">${escape(confidenceScore)}</div><p>${escape(confidenceExplanation)}</p><p>${escape(confidenceAssessment.interpretation)}</p></div>
<div><div class="label">Evidence count</div><div class="value">${escape(confidenceAssessment.evidence_count ?? 0)}</div></div>
<div><div class="label">Evidence quality</div><div class="value">${escape(confidenceAssessment.evidence_quality ?? 'Unavailable')}</div></div>
<div><div class="label">Confidence analysis completion</div><div class="value">${escape(confidenceAssessment.analysis_completion_status ?? 'Not recorded')}</div></div>
<div><div class="label">Processing status</div><div class="value">${escape(formatAnalysisStatus(view.status, 'Unknown'))}</div></div>
<div><div class="label">Recommendation</div><div class="value">${escape(view.action)}</div></div>
<div><div class="label">Duration</div><div class="value">${typeof analysisBudget.elapsed_seconds === 'number' ? `${analysisBudget.elapsed_seconds.toFixed(2)} seconds` : 'Unavailable'}</div></div>
</div></div>
<h2>Executive summary</h2><p>${escape(reportExplanation)}</p>
<h2>File</h2><div class="grid">
<div><div class="label">Filename</div><div class="value">${escape(String(metadata.filename ?? fileInfo.filename ?? 'Message content'))}</div></div>
<div><div class="label">Detected type</div><div class="value">${escape(String(metadata.detected_file_type ?? fileInfo.detected_type ?? 'Unavailable'))}</div></div>
<div><div class="label">Declared MIME type</div><div class="value">${escape(String(metadata.declared_mime_type ?? fileInfo.declared_mime_type ?? 'Unavailable'))}</div></div>
<div><div class="label">Effective MIME type</div><div class="value">${escape(String(metadata.effective_mime_type ?? fileInfo.mime_type ?? 'Unavailable'))}</div></div>
<div><div class="label">Signature MIME type</div><div class="value">${escape(String(metadata.signature_mime_type ?? fileInfo.detected_mime_type ?? 'Unavailable'))}</div></div>
<div><div class="label">MIME normalization</div><div class="value">${escape(String(metadata.mime_normalization ?? fileInfo.mime_normalization ?? 'Unavailable'))}</div></div>
<div><div class="label">Size</div><div class="value">${typeof (metadata.file_size_bytes ?? fileInfo.size_bytes) === 'number' ? `${Number(metadata.file_size_bytes ?? fileInfo.size_bytes).toLocaleString()} bytes` : 'Unavailable'}</div></div>
<div><div class="label">SHA-256</div><div class="value">${escape(String(metadata.sha256 ?? fileInfo.sha256 ?? 'Unavailable'))}</div></div>
</div>
${findings.length ? `<h2>Findings</h2>${list(findings)}` : ''}
<h2>Content analyzed</h2>${view.content ? `<pre>${escape(view.content)}</pre>` : '<p>No extracted content was saved.</p>'}
${evidenceItems.length ? `<h2>Saved analysis notes</h2>${list(evidenceItems)}` : ''}
${evidenceProvenance.length ? `<h2>Evidence findings and provenance (${normalizedEvidence.length} distinct findings)</h2>${list(evidenceProvenance)}` : ''}
${crossMatches.length ? `<h2>Cross-evidence verification</h2>${list(crossMatches)}` : ''}
<h2>Recursive file relationships</h2>${list(treeLines)}
${archiveDetails.length ? `<h2>Archive inspection</h2>${list(archiveDetails)}` : ''}
${textCoverage.length ? `<h2>Text extraction coverage</h2>${list(textCoverage)}` : ''}
<h2>Inspection coverage and model verification</h2><ul>
<li>Priority classification: ${escape(String(analysisBudget.priority_classification ?? 'unknown'))}</li>
<li>Time budget: ${typeof analysisBudget.budget_seconds === 'number' ? `${analysisBudget.budget_seconds} seconds` : 'Unavailable'}; deadline reached: ${escape(String(analysisBudget.deadline_reached ?? 'unknown'))}</li>
<li>Model: ${escape(String(metadata.model_name ?? 'Unavailable'))}; verification status: ${escape(String(metadata.model_verification_status ?? llm.model_verification_status ?? 'Unavailable'))}</li>
</ul>
<h2>Limitations and errors</h2>${list(limitations)}
<h2>Confidence components</h2><pre>${escape(JSON.stringify(confidenceAssessment.components ?? {}, null, 2))}</pre>
<h2>Report details</h2><ul>
<li>Collection position (may change): ${escape(report.report_number ?? 'Unavailable')}</li><li>Report ID: ${escape(report.report_id)}</li><li>Analysis ID: ${escape(report.analysis_id)}</li>
<li>Analysis timestamp: ${escape(formatReportTimestamp(report.analysis_date, report.analysis_time))}</li>
<li>Retention expiry: ${escape(formatReportTimestamp(report.expires_at))}</li><li>Confidence method: ${escape(confidenceAssessment.method)}</li><li>Confidence calibration: ${escape(confidenceAssessment.calibration_status ?? 'provisional_methodology_based')}</li><li>Confidence interpretation: ${escape(confidenceAssessment.interpretation)}</li>
</ul><footer>This export uses the same saved evidence and inspection limits as the report screen. No new analysis was run.</footer>
</body></html>`;
  return html;
}

export function downloadReportHtml(report: SecurityReport) {
  const html = buildReportHtml(report);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `securechat-report-${report.report_id}.html`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function collectTreeLines(fileAnalysis: Record<string, unknown>): string[] {
  if (!Object.keys(fileAnalysis).length) return [];
  const lines: string[] = [];
  const walk = (node: Record<string, unknown>, depth: number, fallback: string, parentPath = '') => {
    const fileInfo = asRecord(node.file_info);
    const name = String(node.display_filename ?? node.filename ?? fileInfo.filename ?? fallback);
    const detected = String(node.detected_type ?? fileInfo.detected_type ?? node.category ?? 'unknown type');
    const status = formatAnalysisStatus(node.processing_status ?? node.analysis_status, 'Unknown status');
    lines.push(`${'  '.repeat(depth)}${name} â€” ${detected} â€” ${status}`);
    const security = asRecord(node.security_analysis);
    const indent = '  '.repeat(depth + 1);
    const memberPath = String(node.relative_archive_path ?? (parentPath ? `${parentPath}!/${name}` : name));
    if (depth > 0) {
      lines.push(`${indent}Archive path: ${memberPath}`);
      const saved = getSavedMemberInspection(node);
      for (const { label, value } of saved.fields) lines.push(`${indent}${label}: ${value}`);
      for (const note of saved.coverageNotes) lines.push(`${indent}Inspection coverage: ${redactDiagnosticText(note)}`);
      if (saved.text) lines.push(`${indent}Extracted member text:\n${saved.text}`);
      if (saved.findings !== null) {
        lines.push(`${indent}${saved.findings.length} canonical finding${saved.findings.length === 1 ? '' : 's'} saved for this member.`);
        for (const finding of saved.findings) {
          lines.push(`${indent}${[finding.id, finding.kind, finding.text, finding.location, finding.explanation].filter(Boolean).join(' | ')}`);
        }
      }
    }
    if (typeof node.extraction_status === 'string') {
      lines.push(`${indent}Extraction status: ${formatAnalysisStatus(node.extraction_status)}`);
    }
    for (const [label, value] of [['Inspection detail', node.message], ['Error', node.error]]) {
      if (typeof value === 'string' && value.trim()) lines.push(`${indent}${label}: ${redactDiagnosticText(value)}`);
    }
    const limitations = [
      ...(Array.isArray(node.limitations) ? node.limitations : []),
      ...(Array.isArray(security.limitations) ? security.limitations : []),
      asRecord(node.content_extraction).limitation,
    ].filter((value): value is string => typeof value === 'string' && Boolean(value.trim()))
      .map(redactDiagnosticText).filter((text, index, items) => items.indexOf(text) === index);
    for (const limitation of limitations) lines.push(`${indent}Limitation: ${limitation}`);
    const members = Array.isArray(security.members_analyzed) ? security.members_analyzed : [];
    for (const child of members) {
      if (child && typeof child === 'object' && !Array.isArray(child)) {
        walk(child as Record<string, unknown>, depth + 1, 'Nested file', memberPath);
      }
    }
  };
  walk(fileAnalysis, 0, 'Uploaded file');
  return lines;
}

function escapeHtml(value: unknown): string {
  return String(value).replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[character] ?? character));
}

function isDisplayableCategory(category: unknown): category is string {
  return typeof category === 'string' &&
    Boolean(category.trim()) &&
    !['unknown', 'analysis incomplete', 'unable to determine', 'no threat detected'].includes(category.trim().toLowerCase());
}
