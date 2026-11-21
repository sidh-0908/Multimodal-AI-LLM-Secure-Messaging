import { getAnalysisSummary } from '@/utils/analysisSummary';
import { formatAnalysisStatus } from '@/utils/analysisDisplay';
import { redactDiagnosticText } from '@/utils/diagnostics';
import './analysis-status-summary.css';

export default function AnalysisStatusSummary({ analysis }: { analysis: unknown }) {
  const summary = getAnalysisSummary(analysis);
  const value = analysis && typeof analysis === 'object' ? analysis as Record<string, unknown> : {};
  const file = value.file_analysis && typeof value.file_analysis === 'object' ? value.file_analysis as Record<string, unknown> : {};
  const extraction = file.content_extraction_details && typeof file.content_extraction_details === 'object'
    ? file.content_extraction_details as Record<string, unknown> : {};
  if (!summary.isLog && ['document', 'pdf', 'archive'].includes(String(file.category))) {
    const coverage = Array.isArray(extraction.coverage_notes) ? extraction.coverage_notes.filter((item): item is string => typeof item === 'string') : [];
    return <section className="analysis-status-summary" aria-label={file.category === 'archive' ? 'Archive inspection scope' : file.category === 'pdf' ? 'PDF inspection scope' : 'Document inspection scope'}>
      <dl>
        <div><dt>Deterministic analysis</dt><dd>{formatAnalysisStatus(summary.deterministicStatus)}</dd></div>
        <div><dt>Local AI interpretation</dt><dd>{formatAnalysisStatus(summary.modelStatus)}</dd></div>
        <div><dt>Text extraction</dt><dd>{formatAnalysisStatus(extraction.text_extraction_status ?? file.content_extraction_status)}</dd></div>
        {typeof extraction.ocr_status === 'string' && <div><dt>Embedded-image OCR</dt><dd>{formatAnalysisStatus(extraction.ocr_status)}</dd></div>}
        {typeof extraction.inspection_scope === 'string' && <div><dt>Inspection scope</dt><dd>{extraction.inspection_scope.replace(/_/g, ' ')}</dd></div>}
      </dl>
      {coverage.map((note) => <p key={note}>{redactDiagnosticText(note)}</p>)}
    </section>;
  }
  if (!summary.isLog) return null;
  return <section className="analysis-status-summary" aria-label="Deterministic analysis and local AI interpretation">
    <dl>
      <div><dt>Deterministic analysis</dt><dd>{formatAnalysisStatus(summary.deterministicStatus)}</dd></div>
      <div><dt>Local AI interpretation</dt><dd>{summary.modelStatus === 'verified' ? 'Complete (summary only)' : formatAnalysisStatus(summary.modelStatus)}</dd></div>
      <div><dt>Unique findings</dt><dd>{summary.uniqueFindings ?? 'Unavailable'}</dd></div>
      <div><dt>Parsed events</dt><dd>{summary.parsedEvents ?? 'Unavailable'}</dd></div>
      <div><dt>Highest rule severity</dt><dd>{summary.highestSeverity ?? 'No supported severity'}</dd></div>
      <div><dt>Highest recorded severity</dt><dd>{summary.highestObservedSeverity ?? 'No recorded severity'}</dd></div>
      <div><dt>Cross-source corroboration</dt><dd>{summary.corroboration ? 'Recorded' : 'None'} · {summary.independentSources ?? 'Unknown'} source(s)</dd></div>
    </dl>
    <p>Recorded log signals require review; they do not establish compromise or attachment safety.</p>
    {summary.eventCounts.length > 0 && <details><summary>Event counts</summary><dl>{summary.eventCounts.map(([name, total]) => <div key={name}><dt>{name.replace(/_/g, ' ')}</dt><dd>{total}</dd></div>)}</dl></details>}
    {summary.partialReason && <p role="status">Interpretation or retry limitation: {redactDiagnosticText(summary.partialReason)}</p>}
  </section>;
}
