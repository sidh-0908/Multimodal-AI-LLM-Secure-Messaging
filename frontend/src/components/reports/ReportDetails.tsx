import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  AlertCircle, BarChart3, Check, ChevronDown, ChevronRight, Clock3,
  Copy, Database, Download, FileText, Info, Settings2, ShieldAlert,
  ShieldCheck, Trash2, TriangleAlert, UserRound,
} from 'lucide-react';
import ArchiveInspectionSummary from '@/components/analysis/ArchiveInspectionSummary';
import AnalysisStatusSummary from '@/components/analysis/AnalysisStatusSummary';
import ConfidenceIndicator from '@/components/analysis/ConfidenceIndicator';
import ConfidenceAssessmentSummary from '@/components/analysis/ConfidenceAssessmentSummary';
import SavedMemberInspection from '@/components/analysis/SavedMemberInspection';
import AnalysisProgress from '@/components/chat/AnalysisProgress';
import { retryReportAnalysis } from '@/services/reportAnalysisService';
import type { AnalysisProgressSnapshot, SecurityReport } from '@/types';
import { formatAnalysisStatus, formatStaticIndicatorList, getArchiveInspectionStats } from '@/utils/analysisDisplay';
import { redactDiagnosticText, redactDiagnosticValue } from '@/utils/diagnostics';
import { downloadReportHtml } from '@/utils/reportExport';
import { getReportPresentation, formatReportTimestamp, formatReportCrossMatches } from '@/utils/reportPresentation';
import { confidenceStrength } from '@/utils/confidence';
import './report-details.css';

interface ReportDetailsProps {
  report: SecurityReport;
  onDelete: () => void;
  onDownload?: () => void;
  onRefresh?: (report: SecurityReport) => void;
}

type RecordValue = Record<string, unknown>;

function asRecord(value: unknown): RecordValue {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as RecordValue : {};
}

function records(value: unknown): RecordValue[] {
  return Array.isArray(value) ? value.filter((item) => item && typeof item === 'object' && !Array.isArray(item)).map(asRecord) : [];
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && Boolean(item.trim())) : [];
}

function readable(value: unknown): string {
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return typeof value === 'string' || typeof value === 'number' ? String(value) : '';
}

function humanize(value: unknown): string {
  return readable(value).replace(/_/g, ' ');
}

function DataRow({ label, value }: { label: string; value: unknown }) {
  const text = readable(value);
  if (!text) return null;
  return <div className="report-detail-row"><dt>{label}</dt><dd>{text}</dd></div>;
}

function InfoPanel({ title, icon, children }: { title: string; icon: ReactNode; children: ReactNode }) {
  return (
    <section className="report-detail-panel" aria-label={title}>
      <h3 className="report-detail-panel-title">{icon}{title}</h3>
      <div className="report-detail-panel-body">{children}</div>
    </section>
  );
}

function FileTreeNode({ node, depth = 0, parentPath = '' }: { node: RecordValue; depth?: number; parentPath?: string }) {
  const info = asRecord(node.file_info);
  const security = asRecord(node.security_analysis);
  const nested = records(security.members_analyzed);
  const indicators = formatStaticIndicatorList(security.suspicious_indicators);
  const references = records(node.evidence_references);
  const limitations = [...strings(node.limitations), ...strings(security.limitations),
    readable(asRecord(node.content_extraction).limitation)].filter(Boolean)
    .map(redactDiagnosticText).filter((text, index, items) => items.indexOf(text) === index);
  const label = readable(node.display_filename ?? node.filename ?? info.filename) || 'Uploaded file';
  const memberPath = readable(node.relative_archive_path) || (parentPath ? `${parentPath}!/${label}` : label);
  return (
    <details className="report-file-node" open={depth === 0}>
      <summary>
        <ChevronRight aria-hidden="true" size={15} />
        <span>{label}</span>
        <span className="report-detail-chip">{formatAnalysisStatus(node.processing_status ?? node.analysis_status)}</span>
      </summary>
      <div className="report-file-node-body">
        <dl>
          <DataRow label="Detected type" value={node.detected_type ?? info.detected_type ?? node.category} />
          <DataRow label="Archive path" value={depth > 0 ? memberPath : node.relative_archive_path} />
          <DataRow label="Item ID" value={node.item_id} />
          <DataRow label="Extraction status" value={typeof node.extraction_status === 'string' ? formatAnalysisStatus(node.extraction_status) : undefined} />
          <DataRow label="Inspection detail" value={redactDiagnosticText(readable(node.message))} />
          <DataRow label="Error" value={redactDiagnosticText(readable(node.error))} />
        </dl>
        {limitations.length > 0 && <ul className="report-detail-list" aria-label="File inspection limitations">{limitations.map((text) => <li key={text}>{text}</li>)}</ul>}
        {indicators.length > 0 && <ul className="report-detail-list">{indicators.map((text, index) => <li key={index}>{text}</li>)}</ul>}
        {references.length > 0 && (
          <div className="report-file-references">
            <p>{references.length} linked evidence item{references.length === 1 ? '' : 's'}</p>
            {references.map((reference, index) => <code key={index}>{readable(reference.evidence_id ?? reference.id ?? reference.item_id) || humanize(reference.kind ?? reference.source)}</code>)}
          </div>
        )}
        {depth > 0 && <SavedMemberInspection node={node} />}
        {nested.map((child, index) => <FileTreeNode key={readable(child.item_id) || index} node={child} depth={depth + 1} parentPath={memberPath} />)}
      </div>
    </details>
  );
}

export default function ReportDetails({ report, onDelete, onDownload, onRefresh }: ReportDetailsProps) {
  const view = getReportPresentation(report);
  const analysis = asRecord(report.analysis_result);
  const metadata = view.metadata;
  const llm = asRecord(analysis.llm_analysis);
  const file = asRecord(analysis.file_analysis);
  const fileInfo = asRecord(file.file_info);
  const extraction = asRecord(file.content_extraction);
  const savedEvidence = asRecord(analysis.evidence);
  const cross = asRecord(analysis.cross_verification ?? savedEvidence.cross_verification);
  const budget = asRecord(metadata.analysis_budget ?? analysis.analysis_budget);
  const archiveStats = getArchiveInspectionStats(file);
  const outcomeIcon = view.tone === 'threat' ? <ShieldAlert /> : view.tone === 'safe' ? <ShieldCheck /> : <TriangleAlert />;
  const hasFile = Boolean(metadata.filename || fileInfo.filename || Object.keys(file).length);
  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(new Set());
  const [copyStatus, setCopyStatus] = useState('');
  const [retrying, setRetrying] = useState(false);
  const [retryError, setRetryError] = useState('');
  const [retryProgress, setRetryProgress] = useState<AnalysisProgressSnapshot | null>(null);
  const retryController = useRef<AbortController | null>(null);
  useEffect(() => () => retryController.current?.abort(), []);
  const retry = async () => {
    if (retryController.current) return;
    const controller = new AbortController();
    retryController.current = controller;
    setRetrying(true); setRetryError(''); setRetryProgress(null);
    try {
      const result = await retryReportAnalysis(report, { signal: controller.signal, onProgress: setRetryProgress });
      if (controller.signal.aborted) return;
      onRefresh?.(result.report);
      setRetryError(result.error ?? '');
    } catch (failure) {
      if (!controller.signal.aborted) setRetryError(redactDiagnosticText(failure instanceof Error ? failure.message : 'Analysis could not be retried.'));
    } finally {
      if (!controller.signal.aborted) setRetrying(false);
      if (retryController.current === controller) retryController.current = null;
    }
  };
  const evidenceId = useId();

  // A normalized ID represents one finding even when several extraction stages
  // record it. Do not count model repetitions as independent corroboration.
  const findings = useMemo(() => {
    const canonical = records(cross.normalized_evidence);
    const seen = new Set<string>();
    return canonical.filter((item) => {
      const identity = readable(item.id) || `${readable(item.kind)}:${readable(item.matched_evidence)}`;
      if (seen.has(identity)) return false;
      seen.add(identity);
      return true;
    });
  }, [cross.normalized_evidence]);
  const findingKeys = findings.map((item, index) => readable(item.id) || `finding-${index}`);
  const allExpanded = findings.length > 0 && findingKeys.every((key) => expandedFindings.has(key));
  const urls = records(savedEvidence.url_analysis ?? analysis.url_analysis ?? llm.url_analysis);
  const crossMatches = formatReportCrossMatches(cross.cross_evidence_matches);
  const content = view.content;
  const legacyEvidence = strings(report.evidence);
  const deterministicFindings = strings(report.deterministic_findings ?? analysis.deterministic_findings);
  const incomplete = view.incomplete;
  const warnings = view.warnings;

  const toggleFinding = (key: string) => setExpandedFindings((previous) => {
    const next = new Set(previous);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  const copyContent = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(content);
      } else {
        const textarea = document.createElement('textarea');
        const previousFocus = document.activeElement;
        textarea.value = content;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        try {
          textarea.select();
          if (!document.execCommand('copy')) throw new Error('Copy unavailable');
        } finally {
          textarea.remove();
          if (previousFocus instanceof HTMLElement) previousFocus.focus({ preventScroll: true });
        }
      }
      setCopyStatus('Content copied');
    } catch {
      setCopyStatus('Copy failed. Select the content and copy it manually.');
    }
  };

  return (
    <div className={`report-details report-details--${view.tone}`}>
      <div className="report-detail-toolbar">
        <p>Detailed analysis result and technical information</p>
        <div className="report-detail-actions">
          <button type="button" className="report-detail-button" disabled={retrying} onClick={() => void retry()}>{retrying ? 'Retrying…' : 'Retry Analysis'}</button>
          <button type="button" className="report-detail-button" onClick={onDownload ?? (() => downloadReportHtml(report))}><Download size={17} aria-hidden="true" />Download printable report</button>
          <button type="button" className="report-detail-button report-detail-button--danger" disabled={retrying} onClick={onDelete}><Trash2 size={17} aria-hidden="true" />Delete report</button>
        </div>
      </div>

      <AnalysisStatusSummary analysis={analysis} />
      {retrying && <div role="status">Retrying security analysis. Saved findings remain available.</div>}
      {retrying && retryProgress && <AnalysisProgress progress={retryProgress} />}
      {retryError && <p role="alert">{retryError}</p>}

      <div className="report-detail-layout">
        <div className="report-detail-main">
          <section className="report-result-banner" aria-label="Final analysis result">
            <div className="report-result-icon" aria-hidden="true">{outcomeIcon}</div>
            <div className="report-result-copy">
              <div className="report-result-heading"><span className="report-detail-eyebrow">Final result</span><div className="report-result-badges"><span className="report-detail-chip">{view.risk} risk</span><span className="report-detail-chip">{formatAnalysisStatus(view.status)}</span></div></div>
              <h3>{view.outcome}</h3>
              {view.category && <p className="report-result-category">{view.tone === 'undetermined' ? 'Preliminary category' : 'Threat category'}: <strong>{view.category}</strong></p>}
              <p className="report-result-explanation">{view.explanation}</p>
            </div>
          </section>

          <div className="report-detail-metrics" aria-label="Assessment summary">
            <section className="report-detail-metric report-detail-metric--confidence" aria-label="Confidence">
              <ConfidenceIndicator assessment={view.confidence} compact />
              <div><p>Confidence score</p><strong>{confidenceStrength(view.confidence.score)}</strong><small className="confidence-provisional">Provisional estimate</small></div>
            </section>
            <section className="report-detail-metric report-detail-metric--risk" aria-label="Risk level"><div className="report-detail-metric-icon"><BarChart3 aria-hidden="true" /></div><div><p>Risk level</p><strong>{view.risk}</strong></div></section>
            <section className="report-detail-metric report-detail-metric--processing" aria-label="Processing status"><div className="report-detail-metric-icon"><Settings2 aria-hidden="true" /></div><div><p>Processing</p><strong>{formatAnalysisStatus(view.status)}</strong></div></section>
            <section className="report-detail-metric report-detail-metric--action" aria-label="Recommended action"><div className="report-detail-metric-icon"><FileText aria-hidden="true" /></div><div><p>Recommended action</p><strong>{view.action}</strong></div></section>
          </div>

          <ConfidenceAssessmentSummary assessment={view.confidence} outcome={view.outcome} compact />

          {(incomplete || warnings.length > 0) && (
            <section className="report-detail-warning" aria-label="Analysis limitations">
              <AlertCircle aria-hidden="true" />
              <div>
                {incomplete && <p>Some analysis steps did not complete. Do not treat this content as cleared or safe.</p>}
                {warnings.length > 0 && <ul>{warnings.map((warning, index) => <li key={index}>{redactDiagnosticText(warning)}</li>)}</ul>}
              </div>
            </section>
          )}

          <section className="report-detail-panel report-findings" aria-labelledby={evidenceId}>
            <div className="report-detail-panel-title report-findings-heading">
              <h3 id={evidenceId}><Database aria-hidden="true" />Evidence findings <span>({findings.length} distinct {findings.length === 1 ? 'finding' : 'findings'})</span></h3>
              {findings.length > 0 && <button type="button" className="report-detail-button report-detail-button--small" onClick={() => setExpandedFindings(allExpanded ? new Set() : new Set(findingKeys))}><ChevronDown size={15} aria-hidden="true" />{allExpanded ? 'Collapse All' : 'Expand All'}</button>}
            </div>
            <div className="report-detail-panel-body">
              {findings.length === 0 ? <p className="report-detail-empty">No canonical deterministic findings were saved for this report. This does not establish that the content is safe.</p> : (
                <div className="report-finding-list">
                  {findings.map((item, index) => {
                    const key = findingKeys[index];
                    const expanded = expandedFindings.has(key);
                    const provenance = records(item.provenance);
                    const scope = readable(item.observation_scope);
                    const reported = scope === 'reported_in_document_text' || strings(item.observation_scopes).includes('reported_in_document_text');
                    const detailId = `${evidenceId}-finding-${index}`;
                    return (
                      <article key={key} className={`report-finding${expanded ? ' report-finding--expanded' : ''}`}>
                        <button type="button" className="report-finding-toggle" aria-expanded={expanded} aria-controls={detailId} onClick={() => toggleFinding(key)}>
                          <span className="report-finding-dot" aria-hidden="true" />
                          <span className="report-finding-summary"><span className="report-finding-title">{humanize(item.kind) || 'Deterministic finding'}<span className="report-detail-chip report-detail-chip--source">{humanize(item.source) || 'Source unavailable'}</span></span><span className="report-finding-excerpt">{readable(item.matched_evidence) || readable(item.explanation) || 'No excerpt was saved.'}</span><span className="report-finding-id">{readable(item.id) || 'Evidence identifier unavailable'}</span></span>
                          <ChevronRight className="report-finding-chevron" size={20} aria-hidden="true" />
                        </button>
                        <div className="report-finding-body" id={detailId} hidden={!expanded}>
                          {typeof item.explanation === 'string' && <p>{item.explanation}</p>}
                          {reported && <p className="report-finding-scope"><Info size={15} aria-hidden="true" />Described in document text; not independently observed.</p>}
                          <dl><DataRow label="Finding category" value={humanize(item.kind)} /><DataRow label="Source artifact" value={item.source} /><DataRow label="Extraction method" value={humanize(item.extraction_method)} /><DataRow label="Observation scope" value={humanize(scope)} /><DataRow label="Independent observation" value={item.independent_observation} /><DataRow label="Evidence identifier" value={item.id} /></dl>
                          {provenance.length > 0 && <div className="report-finding-provenance"><h4>Recorded provenance</h4>{provenance.map((source, sourceIndex) => <dl key={sourceIndex}><DataRow label="Source" value={source.source} /><DataRow label="Method" value={humanize(source.extraction_method)} /><DataRow label="Filename" value={source.file_name} /><DataRow label="SHA-256" value={source.file_sha256} /></dl>)}</div>}
                        </div>
                      </article>
                    );
                  })}
                </div>
              )}

              {content && <section className="report-content-section" aria-label="Content analyzed"><div className="report-content-heading"><h4><FileText size={20} aria-hidden="true" />Content analyzed</h4><button type="button" className="report-detail-copy" onClick={() => void copyContent()} aria-label="Copy extracted content" title="Copy extracted content">{copyStatus === 'Content copied' ? <Check size={17} aria-hidden="true" /> : <Copy size={17} aria-hidden="true" />}</button></div><pre className="report-extracted-content" tabIndex={0} aria-label="Extracted content preview">{content}</pre><p className="report-copy-status" role="status">{copyStatus}</p><details className="report-technical-disclosure"><summary><FileText size={16} aria-hidden="true" />Full extracted content<ChevronDown size={16} aria-hidden="true" /></summary><pre className="report-extracted-content report-extracted-content--full" tabIndex={0} aria-label="Full extracted content">{content}</pre></details></section>}
            </div>
          </section>

          <details className="report-technical-disclosure report-technical-section">
            <summary><Settings2 size={19} aria-hidden="true" />Supporting checks and technical details<ChevronDown size={17} aria-hidden="true" /></summary>
            <div className="report-technical-body">
              <section className="report-confidence-explanation"><h4>Confidence score: {view.confidence.score}%</h4><p>{view.confidence.explanation}</p><dl><DataRow label="Method" value={view.confidence.method} /><DataRow label="Calibration" value={view.confidence.calibration_status} /><DataRow label="Evidence count" value={view.confidence.evidence_count} /><DataRow label="Evidence quality" value={view.confidence.evidence_quality} /><DataRow label="Analysis completion" value={view.confidence.analysis_completion_status} /><DataRow label="Interpretation" value={view.confidence.interpretation} /></dl><pre className="report-raw-content">{JSON.stringify(view.confidence.components, null, 2)}</pre></section>
              {Object.keys(file).length > 0 && <section><h4>Recursive file relationships</h4><FileTreeNode node={file} /></section>}
              <ArchiveInspectionSummary stats={archiveStats} />
              {urls.length > 0 && <section><h4>URL checks</h4>{urls.map((url, index) => <div className="report-url-check" key={index}><code>{readable(url.url)}</code><dl><DataRow label="Domain" value={url.domain} /><DataRow label="Uses HTTPS" value={url.uses_https} /><DataRow label="IP address domain" value={url.domain_is_ip} /><DataRow label="Reserved test domain" value={url.is_reserved_test_domain} /></dl>{strings(url.risk_indicators).length > 0 && <ul className="report-detail-list">{strings(url.risk_indicators).map((indicator, indicatorIndex) => <li key={indicatorIndex}>{humanize(indicator)}</li>)}</ul>}{strings(url.suspicious_path_terms).length > 0 && <p>Suspicious path terms: {strings(url.suspicious_path_terms).join(', ')}</p>}{strings(url.brand_impersonation_suspected).length > 0 && <p>Suspected brand impersonation: {strings(url.brand_impersonation_suspected).join(', ')}</p>}</div>)}</section>}
              <section><h4>Cross-evidence verification</h4><dl><DataRow label="Cross-evidence detected" value={cross.cross_evidence_detected} /><DataRow label="Evidence sources" value={strings(cross.evidence_sources).join(', ')} /><DataRow label="Finding count definition" value={humanize(cross.finding_count_definition)} /></dl>{crossMatches.length > 0 ? <ul className="report-detail-list">{crossMatches.map((match, index) => <li key={index}>{match}</li>)}</ul> : <p>No independent cross-source match was recorded.</p>}</section>
              {deterministicFindings.length > 0 && <section><h4>Saved deterministic findings</h4><ul className="report-detail-list">{deterministicFindings.map((finding, index) => <li key={index}>{finding}</li>)}</ul></section>}
              {legacyEvidence.length > 0 && <section><h4>Saved analysis notes</h4><p className="report-detail-muted">These saved notes are separate from the canonical finding count.</p><ul className="report-detail-list">{legacyEvidence.map((finding, index) => <li key={index}>{finding}</li>)}</ul></section>}
              <details className="report-technical-disclosure"><summary><Database size={16} aria-hidden="true" />Raw saved technical data<ChevronDown size={16} aria-hidden="true" /></summary><pre className="report-raw-content" tabIndex={0}>{JSON.stringify(redactDiagnosticValue({ report_id: report.report_id, analysis_id: report.analysis_id, metadata, analysis: report.analysis_result }), null, 2)}</pre></details>
            </div>
          </details>
        </div>

        <aside className="report-detail-sidebar" aria-label="Report information">
          {hasFile && <InfoPanel title="File Information" icon={<FileText aria-hidden="true" />}><dl><DataRow label="Filename" value={metadata.filename ?? fileInfo.filename} /><DataRow label="Detected type" value={metadata.detected_file_type ?? fileInfo.detected_type} /><DataRow label="Declared MIME type" value={metadata.declared_mime_type ?? fileInfo.declared_mime_type} /><DataRow label="Effective MIME type" value={metadata.effective_mime_type ?? fileInfo.mime_type} /><DataRow label="Signature MIME type" value={metadata.signature_mime_type ?? fileInfo.detected_mime_type} /><DataRow label="MIME normalization" value={humanize(metadata.mime_normalization ?? fileInfo.mime_normalization)} /><DataRow label="Size" value={typeof (metadata.file_size_bytes ?? fileInfo.size_bytes ?? fileInfo.file_size) === 'number' ? `${Number(metadata.file_size_bytes ?? fileInfo.size_bytes ?? fileInfo.file_size).toLocaleString()} bytes` : undefined} /><DataRow label="SHA-256" value={metadata.sha256 ?? fileInfo.sha256} /><DataRow label="Analysis time" value={formatReportTimestamp(report.analysis_date, report.analysis_time)} /></dl></InfoPanel>}
          <InfoPanel title="Sender Information" icon={<UserRound aria-hidden="true" />}><dl><DataRow label="Sender ID" value={report.sender_id} /><DataRow label="Sender status" value={report.sender_status === 'saved_contact' ? 'Saved Contact' : report.sender_status === 'unknown_sender' ? 'Unknown Sender' : 'Status unavailable'} /></dl></InfoPanel>
          <InfoPanel title="Analysis Details" icon={<Settings2 aria-hidden="true" />}><dl><DataRow label="Processing status" value={formatAnalysisStatus(view.status)} /><DataRow label="Text extraction status" value={humanize(extraction.status)} /><DataRow label="Inspection limitation" value={extraction.limitation} /><DataRow label="Input bytes inspected" value={typeof extraction.bytes_inspected === 'number' ? `${extraction.bytes_inspected.toLocaleString()}${typeof extraction.source_size_bytes === 'number' ? ` / ${extraction.source_size_bytes.toLocaleString()}` : ''}` : undefined} /><DataRow label="Characters scanned" value={extraction.characters_inspected} /><DataRow label="Characters retained" value={extraction.characters_retained} /><DataRow label="Bytes not inspected" value={extraction.omitted_bytes} /><DataRow label="Text chunks processed" value={extraction.chunks_processed} /><DataRow label="Stop reason" value={humanize(extraction.stop_reason)} /><DataRow label="Elapsed time" value={typeof budget.elapsed_seconds === 'number' ? `${budget.elapsed_seconds.toFixed(2)} seconds` : undefined} /><DataRow label="Time budget" value={typeof budget.budget_seconds === 'number' ? `${budget.budget_seconds} seconds${budget.priority_classification ? ` (${humanize(budget.priority_classification)})` : ''}` : undefined} /><DataRow label="Deadline reached" value={budget.deadline_reached} /><DataRow label="Model verification" value={humanize(metadata.model_verification_status ?? llm.model_verification_status)} /></dl></InfoPanel>
          <InfoPanel title="Timestamps" icon={<Clock3 aria-hidden="true" />}><dl><DataRow label="Analysis date" value={formatReportTimestamp(report.analysis_date, report.analysis_time)} /><DataRow label="Expiry" value={formatReportTimestamp(report.expires_at)} /></dl><p className="report-retention"><Info size={16} aria-hidden="true" />The backend automatically deletes this report after 30 days. Times shown in IST.</p></InfoPanel>
          <InfoPanel title="Technical Analysis" icon={<Database aria-hidden="true" />}><dl><DataRow label="Report ID" value={report.report_id} /><DataRow label="Analysis ID" value={report.analysis_id} /><DataRow label="Message ID" value={report.message_id} /><DataRow label="Assessment method" value={humanize(report.threat_assessment?.method)} /><DataRow label="Method version" value={report.threat_assessment?.method_version} /><DataRow label="Model" value={metadata.model_name} /></dl></InfoPanel>
        </aside>
      </div>
    </div>
  );
}
