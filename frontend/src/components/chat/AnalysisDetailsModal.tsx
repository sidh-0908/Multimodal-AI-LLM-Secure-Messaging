import { useState } from 'react';
import {
  Brain,
  Check,
  Clipboard,
  FileSearch,
  FileText,
  GitCompareArrows,
  Link2,
  RefreshCw,
  Shield,
} from 'lucide-react';

import AnalysisOutcomeCard from '@/components/analysis/AnalysisOutcomeCard';
import ArchiveInspectionSummary from '@/components/analysis/ArchiveInspectionSummary';
import AnalysisStatusSummary from '@/components/analysis/AnalysisStatusSummary';
import { ArchiveMemberDetails } from '@/components/analysis/SavedMemberInspection';
import Modal from '@/components/ui/Modal';
import WarningIcon from '@/components/ui/WarningIcon';
import type { AIAnalysis, AnalysisEvidenceItem } from '@/types';
import { formatDateTime, isThreatCategory } from '@/utils/format';
import { redactDiagnosticText, redactDiagnosticValue } from '@/utils/diagnostics';
import { hasCompletedDocumentScope } from '@/utils/analysisResult';
import { normalizeConfidenceAssessment } from '@/utils/confidence';
import {
  getArchiveAssessmentExplanation,
  getArchiveInspectionStats,
  formatStaticIndicatorList,
  isArchiveClearanceClaim,
  isArchiveInspectionIncomplete,
  normalizeAttachmentExplanation,
  omitArchiveSummaryForDisplay,
} from '@/utils/analysisDisplay';

interface AnalysisDetailsModalProps {
  open: boolean;
  onClose: () => void;
  analysis: AIAnalysis | null;
  senderId?: string | number;
  senderStatus?: string;
  contentAnalyzed?: string;
  refreshing?: boolean;
  refreshError?: string | null;
  onRefresh?: () => void;
}

function stringList(value: unknown): string[] {
  return formatStaticIndicatorList(value);
}

function readRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

function longText(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value : undefined;
}

function formatCount(value: unknown): string {
  return typeof value === 'number' && Number.isFinite(value)
    ? value.toLocaleString()
    : 'Unavailable';
}

export default function AnalysisDetailsModal({
  open,
  onClose,
  analysis,
  senderId,
  senderStatus,
  contentAnalyzed,
  refreshing = false,
  refreshError,
  onRefresh,
}: AnalysisDetailsModalProps) {
  const [copiedUrl, setCopiedUrl] = useState<string | null>(null);
  if (!analysis) return null;

  const incomplete = analysis.analysis_status === 'incomplete';
  const processingStatus = analysis.processing_status;
  const failed = analysis.analysis_status === 'failed' ||
    ['failed', 'timeout', 'incomplete'].includes(processingStatus ?? '');
  const fileAnalysis = readRecord(analysis.file_analysis);
  const fileInfo = readRecord(fileAnalysis?.file_info);
  const fileSecurity = readRecord(fileAnalysis?.security_analysis);
  const contentExtraction = readRecord(fileAnalysis?.content_extraction);
  const fileInspectionStatus = `${String(fileAnalysis?.analysis_status ?? '')} ${String(fileSecurity?.status ?? '')}`.toLowerCase();
  const fileInspectionLimited = /partial|unsupported|unknown|failed|timeout|incomplete|warning/.test(fileInspectionStatus) ||
    isArchiveInspectionIncomplete(fileAnalysis);
  const archiveInspectionStats = getArchiveInspectionStats(fileAnalysis);
  const displayExplanation = getArchiveAssessmentExplanation(
    analysis.threat_assessment?.explanation || analysis.explanation,
    fileAnalysis,
    analysis.threat_assessment?.outcome,
  );
  const hasProvisionalModelCategory = Boolean(
    analysis.threat_assessment?.outcome === 'Unable to Determine' &&
    analysis.model_threat_category &&
    analysis.model_threat_category !== 'Unknown'
  );
  const hasDeterministicThreat = Boolean(
    analysis.deterministic_findings?.length &&
    isThreatCategory(analysis.threat_category)
  );
  const finalOutcome = analysis.threat_assessment?.outcome ??
    (hasDeterministicThreat ? 'Threat Detected' : null);
  const additionalWarnings = [
    ...(analysis.processing_warnings ?? []),
    ...(analysis.analysis_limitations ?? []),
    ...(analysis.processing_errors ?? []),
    ...(analysis.consistency_check?.warnings ?? []),
    longText(fileAnalysis?.error),
    fileInspectionLimited ? longText(fileSecurity?.message) : undefined,
    analysis.technical_error,
  ]
    .filter((warning): warning is string => Boolean(warning?.trim()))
    .map((warning) => warning.trim())
    .filter((warning, index, warnings) =>
      warnings.findIndex((candidate) => candidate.toLocaleLowerCase() === warning.toLocaleLowerCase()) === index,
    );
  const statusForDisplay =
    failed || incomplete || ['failed', 'timeout'].includes(processingStatus ?? '')
      ? 'failed'
      : ['partial', 'unsupported', 'completed_with_warnings'].includes(processingStatus ?? '')
        ? processingStatus
        : fileInspectionLimited
          ? 'partial'
          : processingStatus || analysis.analysis_status;
  const fileIndicators = stringList(fileSecurity?.suspicious_indicators);
  const extractedFileText = longText(fileAnalysis?.extracted_text);
  const deterministicEvidence = analysis.evidence_items ?? [];
  const evidenceItems: AnalysisEvidenceItem[] = deterministicEvidence;
  const modelEvidence = deterministicEvidence.length ? [] : (analysis.evidence ?? [])
    .map((item) => normalizeAttachmentExplanation(
      item,
      archiveInspectionStats ? fileSecurity?.message : undefined,
    ))
    .filter((item) => Boolean(item) && !(
      isArchiveInspectionIncomplete(fileAnalysis) && isArchiveClearanceClaim(item)
    ));
  const hasNormalizedEvidence = Boolean(analysis.cross_verification?.normalized_evidence?.length);
  const visibleFileIndicators = hasNormalizedEvidence ? [] : fileIndicators.filter((indicator) =>
    !evidenceItems.some((item) => item.text.trim() === indicator.trim()),
  );
  const distinctFindingCount = analysis.cross_verification?.finding_count
    ?? analysis.cross_verification?.normalized_evidence?.length;
  const sourceEvidence = readRecord(analysis.source_evidence);
  const extractedSources = sourceEvidence
    ? Object.entries(sourceEvidence)
        .filter(([key, value]) => key.endsWith('_text') && typeof value === 'string' && value.trim())
    : [];

  const copyUrl = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedUrl(url);
      window.setTimeout(() => setCopiedUrl((current) => current === url ? null : current), 1600);
    } catch {
      setCopiedUrl(null);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="Security Analysis Details" size="xl">
      <div className="min-w-0 space-y-5 overflow-x-hidden">
        <section className="min-w-0 space-y-3">
          <AnalysisOutcomeCard
            outcome={finalOutcome}
            riskLevel={analysis.threat_assessment?.risk_level}
            processingStatus={statusForDisplay}
            category={hasProvisionalModelCategory ? analysis.model_threat_category : analysis.threat_category}
            explanation={displayExplanation}
            confidenceAssessment={normalizeConfidenceAssessment(analysis.confidence_assessment, finalOutcome, analysis)}
            recommendedAction={analysis.threat_assessment?.recommended_action ?? analysis.recommended_action}
            scopedDocumentComplete={hasCompletedDocumentScope(analysis)}
            reportId={analysis.report_id}
            warnings={additionalWarnings}
            warningFailed={failed}
          />
          <ArchiveInspectionSummary stats={archiveInspectionStats} />
          <AnalysisStatusSummary analysis={analysis} />
          {senderStatus === 'unknown_sender' && onRefresh && (
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={onRefresh}
                disabled={refreshing}
                className="inline-flex min-h-9 items-center gap-2 rounded-lg border border-teal-400/30 bg-teal-500/10 px-3 py-2 text-sm font-medium text-teal-100 transition-colors hover:bg-teal-500/20 disabled:cursor-wait disabled:opacity-60"
              >
                <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin motion-reduce:animate-none' : ''}`} />
                {refreshing ? 'Refreshing analysis...' : 'Refresh analysis'}
              </button>
              {refreshing && <span role="status" className="text-xs text-slate-400">Running static checks and local model review...</span>}
            </div>
          )}
          {refreshError && (
            <p role="alert" className="break-words [overflow-wrap:anywhere] rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">
              {redactDiagnosticText(refreshError)}
            </p>
          )}
        </section>

        {(senderId !== undefined || senderStatus) && (
          <Section title="Sender" icon={<Shield className="h-4 w-4" />}>
            {senderId !== undefined && <DataRow label="Sender ID" value={String(senderId)} />}
            {senderStatus && <DataRow label="Trust status" value={senderStatus === 'unknown_sender' ? 'Unknown sender' : 'Saved contact'} />}
          </Section>
        )}

        {contentAnalyzed && (
          <Section title="Message content" icon={<FileText className="h-4 w-4" />}>
            <TextPanel>{contentAnalyzed}</TextPanel>
          </Section>
        )}

        {evidenceItems.length > 0 && (
          <Section
            title={distinctFindingCount === undefined
              ? 'Evidence'
              : `Evidence (${distinctFindingCount} distinct ${distinctFindingCount === 1 ? 'finding' : 'findings'})`}
            icon={<FileSearch className="h-4 w-4" />}
          >
            <div className="space-y-2">
              {evidenceItems.map((item, index) => (
                <div key={`${item.source}-${index}`} className="min-w-0 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3">
                  <div className="mb-1 flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium text-teal-300">{item.source}</span>
                    <span className="text-[10px] uppercase tracking-wide text-slate-500">
                      {item.kind === 'reported'
                        ? 'Reported document text'
                        : item.kind === 'deterministic'
                          ? 'Static check'
                          : 'Local AI'}
                    </span>
                  </div>
                  <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-sm text-slate-300">{item.text}</p>
                </div>
              ))}
            </div>
          </Section>
        )}

        {modelEvidence.length > 0 && (
          <details className="min-w-0 rounded-xl border border-slate-700/60 bg-slate-950/30 p-4">
            <summary className="cursor-pointer text-sm font-semibold text-slate-300">
              Local AI evidence ({modelEvidence.length})
            </summary>
            <div className="mt-3 space-y-2">
              {modelEvidence.map((text, index) => (
                <div key={`${index}-${text}`} className="min-w-0 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3">
                  <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-sm text-slate-300">{text}</p>
                </div>
              ))}
            </div>
          </details>
        )}

        {(analysis.detected_urls?.length ?? 0) > 0 && (
          <Section title="Detected URLs" icon={<Link2 className="h-4 w-4" />}>
            <div className="space-y-2">
              {analysis.detected_urls?.map((url, index) => (
                <div key={`${url}-${index}`} className="flex min-w-0 items-start gap-2 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3">
                  <code className="min-w-0 flex-1 whitespace-pre-wrap break-all [overflow-wrap:anywhere] text-xs text-slate-200">{url}</code>
                  <button type="button" onClick={() => void copyUrl(url)} aria-label="Copy URL" className="shrink-0 rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100">
                    {copiedUrl === url ? <Check className="h-4 w-4" /> : <Clipboard className="h-4 w-4" />}
                  </button>
                </div>
              ))}
            </div>
            <p className="mt-2 text-xs text-slate-500">URLs are shown as text and are not opened from this report.</p>
          </Section>
        )}

        {(analysis.url_analysis?.length ?? 0) > 0 && (
          <Section title="URL checks" icon={<WarningIcon variant="triangle" className="h-4 w-4" />}>
            <div className="space-y-2">
              {analysis.url_analysis?.map((url, index) => (
                <div key={`${url.url}-${index}`} className="min-w-0 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3">
                  <p className="mb-2 break-all font-mono text-xs text-slate-200 [overflow-wrap:anywhere]">{url.url}</p>
                  <div className="grid min-w-0 grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2">
                    <DataRow label="Domain" value={url.domain} />
                    <DataRow label="HTTPS" value={url.uses_https ? 'Yes' : 'No'} />
                    <DataRow label="IP address host" value={url.domain_is_ip ? 'Yes' : 'No'} />
                    {url.is_reserved_test_domain && <DataRow label="Domain status" value="Reserved test domain; no live-site reputation checked" />}
                    {!!url.brand_impersonation_suspected?.length && <DataRow label="Possible brand resemblance" value={`${url.brand_impersonation_suspected.join(', ')} (static review signal)`} />}
                    <DataRow label="URL length" value={String(url.url_length)} />
                  </div>
                  {url.suspicious_path_terms.length > 0 && <StringList title="Suspicious path terms" items={url.suspicious_path_terms} />}
                  {url.risk_indicators.length > 0 && <StringList title="Static risk indicators" items={url.risk_indicators} />}
                </div>
              ))}
            </div>
          </Section>
        )}

        {fileAnalysis && (
          <Section title="File and content analysis" icon={<FileText className="h-4 w-4" />}>
            <div className="space-y-3">
              <div className="grid min-w-0 grid-cols-1 gap-x-4 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3 sm:grid-cols-2">
                {Object.entries(fileInfo ?? {}).map(([key, value]) => (
                  <DataRow key={key} label={key.replace(/_/g, ' ')} value={displayValue(value)} />
                ))}
                {typeof fileAnalysis.detected_type === 'string' && <DataRow label="Detected type" value={fileAnalysis.detected_type} />}
                {typeof fileAnalysis.analysis_status === 'string' && <DataRow label="Inspection status" value={fileAnalysis.analysis_status} />}
                {typeof fileSecurity?.status === 'string' && <DataRow label="Static security status" value={fileSecurity.status} />}
              </div>
              {contentExtraction && (
                <div className="grid min-w-0 grid-cols-1 gap-x-4 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3 sm:grid-cols-2">
                  <DataRow
                    label="Text extraction status"
                    value={String(contentExtraction.status ?? 'Unavailable')}
                  />
                  <DataRow
                    label="Input bytes inspected"
                    value={`${formatCount(contentExtraction.bytes_inspected ?? contentExtraction.input_bytes_read_for_text)} / ${formatCount(contentExtraction.source_size_bytes)}`}
                  />
                  <DataRow
                    label="Decoded characters scanned"
                    value={formatCount(contentExtraction.characters_inspected)}
                  />
                  <DataRow
                    label="Characters retained for downstream analysis"
                    value={formatCount(contentExtraction.characters_retained)}
                  />
                  <DataRow
                    label="Bytes not inspected"
                    value={formatCount(contentExtraction.omitted_bytes)}
                  />
                  <DataRow
                    label="Text chunks processed"
                    value={formatCount(contentExtraction.chunks_processed)}
                  />
                  {typeof contentExtraction.stop_reason === 'string' && (
                    <DataRow label="Stop reason" value={contentExtraction.stop_reason} />
                  )}
                  {typeof contentExtraction.limitation === 'string' && (
                    <DataRow label="Limitation" value={contentExtraction.limitation} />
                  )}
                </div>
              )}
              {!archiveInspectionStats && typeof fileSecurity?.message === 'string' && <p className="break-words text-sm text-slate-300 [overflow-wrap:anywhere]">{fileSecurity.message}</p>}
              {visibleFileIndicators.length > 0 && <StringList title="Static file indicators" items={visibleFileIndicators} />}
              {archiveInspectionStats && <ArchiveMemberDetails node={fileAnalysis} />}
              {extractedFileText && (
                <details className="rounded-lg border border-slate-700/50 bg-slate-950/40 p-3">
                  <summary className="cursor-pointer text-sm font-medium text-slate-300">Extracted file text</summary>
                  <TextPanel>{extractedFileText}</TextPanel>
                </details>
              )}
            </div>
          </Section>
        )}

        {extractedSources.length > 0 && (
          <Section title="Extracted content by source" icon={<FileSearch className="h-4 w-4" />}>
            <div className="space-y-2">
              {extractedSources.map(([key, value]) => (
                <details key={key} className="min-w-0 rounded-lg border border-slate-700/50 bg-slate-950/40 p-3">
                  <summary className="cursor-pointer break-words text-sm font-medium text-slate-300">{key.replace(/_text$/, '').replace(/_/g, ' ')}</summary>
                  <TextPanel>{String(value)}</TextPanel>
                </details>
              ))}
            </div>
          </Section>
        )}

        {analysis.cross_verification && (
          <Section title="Cross-evidence verification" icon={<GitCompareArrows className="h-4 w-4" />}>
            <DataRow label="Evidence sources" value={String(analysis.cross_verification.evidence_sources?.length ?? 0)} />
            {distinctFindingCount !== undefined && (
              <DataRow
                label="Distinct evidence findings"
                value={`${distinctFindingCount} (unique normalized evidence IDs)`}
              />
            )}
            <DataRow
              label="Independent corroboration"
              value={analysis.confidence_assessment?.criteria?.independent_cross_source_corroboration ? 'Recorded across independent sources' : 'Not recorded'}
            />
            <DataRow label="Cross-evidence match" value={analysis.cross_verification.cross_evidence_detected ? 'Detected' : 'Not detected'} />
            <StringList title="Sources checked" items={analysis.cross_verification.evidence_sources ?? []} />
            <StringList title="Matches" items={analysis.cross_verification.cross_evidence_matches ?? []} />
            <StringList title="Findings" items={analysis.cross_verification.findings ?? []} />
          </Section>
        )}

        {analysis.consistency_check && (
          <Section title="Consistency checks" icon={<Check className="h-4 w-4" />}>
            <DataRow label="Result" value={analysis.consistency_check.is_consistent ? 'Consistent' : 'Warnings found'} />
            <StringList title="Warnings" items={(analysis.consistency_check.warnings ?? []).map(redactDiagnosticText)} />
            {analysis.consistency_check.checks?.map((check, index) => (
              <DataRow key={`${check.check}-${index}`} label={check.check} value={check.passed ? 'Passed' : 'Failed'} />
            ))}
          </Section>
        )}

        {(analysis.credential_request_evidence || analysis.is_threat !== undefined || analysis.technical_error || analysis.raw_response_excerpt || fileAnalysis) && (
          <details className="min-w-0 rounded-xl border border-slate-700/60 bg-slate-950/30 p-4">
            <summary className="flex cursor-pointer list-none items-center gap-2 text-sm font-semibold text-slate-300">
              <Brain className="h-4 w-4 text-teal-400" /> Technical details
            </summary>
            <div className="mt-3 min-w-0 space-y-3">
              {analysis.credential_request_evidence && (
                <Section title="Credential request checks" icon={<WarningIcon variant="triangle" className="h-4 w-4" />}>
                  <DataRow label="Credential request" value={analysis.credential_request_evidence.credential_request_detected ? 'Detected' : 'Not detected'} />
                  <DataRow label="Urgency indicators" value={analysis.credential_request_evidence.urgency_indicators ? 'Detected' : 'Not detected'} />
                  {analysis.credential_request_evidence.financial_information_request_detected !== undefined && <DataRow label="Financial information request" value={analysis.credential_request_evidence.financial_information_request_detected ? 'Detected' : 'Not detected'} />}
                  <StringList title="Credential types" items={analysis.credential_request_evidence.credential_request_types ?? []} />
                  <StringList title="Financial information types" items={analysis.credential_request_evidence.financial_information_request_types ?? []} />
                </Section>
              )}
              {fileAnalysis && (
                <div>
                  <p className="mb-1 text-xs font-medium text-slate-500">File inspection metadata</p>
                  <TextPanel>{JSON.stringify(redactDiagnosticValue(omitArchiveSummaryForDisplay(withoutExtractedText(fileAnalysis))), null, 2)}</TextPanel>
                </div>
              )}
              {additionalWarnings.length > 0 && (
                <Section title="Other processing notes" icon={null}>
                  <StringList title="Warnings, limitations, and errors" items={additionalWarnings.map(redactDiagnosticText)} />
                </Section>
              )}
              {analysis.is_threat !== undefined && <DataRow label="Model threat flag" value={analysis.is_threat ? 'Threat indicated' : 'No threat indicated'} />}
              {analysis.technical_error && (
                <div>
                  <p className="mb-1 text-xs font-medium text-slate-500">Diagnostic</p>
                  <TextPanel>{redactDiagnosticText(analysis.technical_error)}</TextPanel>
                </div>
              )}
              {analysis.raw_response_excerpt && (
                <div>
                  <p className="mb-1 text-xs font-medium text-slate-500">Raw model response excerpt</p>
                  <TextPanel>{redactDiagnosticText(analysis.raw_response_excerpt)}</TextPanel>
                </div>
              )}
            </div>
          </details>
        )}

        {analysis.analyzed_at && (
          <p className="border-t border-slate-800 pt-3 text-center text-xs text-slate-500">
            Last analyzed: {formatDateTime(analysis.analyzed_at)}
          </p>
        )}
      </div>
    </Modal>
  );
}

function Section({ title, icon, children }: { title: string; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="min-w-0">
      <div className="mb-2 flex items-center gap-2 text-teal-400">
        {icon}<h4 className="text-sm font-semibold text-slate-200">{title}</h4>
      </div>
      <div className="ml-0 min-w-0 space-y-1 sm:ml-6">{children}</div>
    </section>
  );
}

function DataRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex min-w-0 flex-wrap items-start gap-x-2 py-1 text-sm">
      <span className="shrink-0 capitalize text-slate-500">{label}:</span>
      <span className="min-w-0 flex-1 break-words text-slate-300 [overflow-wrap:anywhere]">{value}</span>
    </div>
  );
}

function StringList({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div className="mt-2 min-w-0">
      <p className="mb-1 text-xs font-medium text-slate-500">{title}</p>
      <ul className="space-y-1">
        {items.map((item, index) => <li key={`${item}-${index}`} className="whitespace-pre-wrap break-words text-sm text-slate-300 [overflow-wrap:anywhere]">• {item}</li>)}
      </ul>
    </div>
  );
}

function TextPanel({ children }: { children: string }) {
  return (
    <div className="mt-2 max-h-64 min-w-0 overflow-y-auto overflow-x-hidden whitespace-pre-wrap break-words rounded-lg border border-slate-700/50 bg-slate-950/50 p-3 text-sm text-slate-300 [overflow-wrap:anywhere]">
      {children}
    </div>
  );
}

function displayValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function withoutExtractedText(value: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([key]) => key !== 'extracted_text'));
}
