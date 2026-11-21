import { memo, useId, useState, type ReactNode } from 'react';
import {
  ArrowRight, Check, ChevronDown, ChevronRight, Database, FileText, Info,
  Link2, LoaderCircle, ScanLine, Settings, Shield, ShieldAlert, ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';

import ArchiveInspectionSummary from '@/components/analysis/ArchiveInspectionSummary';
import AnalysisStatusSummary from '@/components/analysis/AnalysisStatusSummary';
import ConfidenceAssessmentSummary from '@/components/analysis/ConfidenceAssessmentSummary';
import ConfidenceIndicator from '@/components/analysis/ConfidenceIndicator';
import Modal from '@/components/ui/Modal';
import WarningIcon from '@/components/ui/WarningIcon';
import type { AIAnalysis, AnalysisProgressJob } from '@/types';
import {
  formatAnalysisStatus, getArchiveAssessmentExplanation, getArchiveInspectionStats,
  isArchiveInspectionIncomplete, omitArchiveSummaryForDisplay,
} from '@/utils/analysisDisplay';
import { getResultEvidence, getResultState, type ResultEvidence } from '@/utils/analysisResult';
import { confidenceStrength, normalizeConfidenceAssessment } from '@/utils/confidence';
import { getAnalysisSummary } from '@/utils/analysisSummary';
import { redactDiagnosticText, redactDiagnosticValue } from '@/utils/diagnostics';

import './security-result-card.css';

interface SecurityResultCardProps {
  analysis?: AIAnalysis;
  job?: AnalysisProgressJob;
  onShowDetails?: () => void;
  onRetry?: () => void;
  retrying?: boolean;
}

type Detail = 'risk' | 'processing' | 'action' | 'warning' | 'technical' | 'confidence' | ResultEvidence;
const EMPTY_ANALYSIS: AIAnalysis = {};
const detailTitles = {
  risk: 'Risk level and supporting evidence', processing: 'Processing details',
  action: 'Recommended action', warning: 'Inspection coverage', technical: 'Technical details',
  confidence: 'Confidence score details',
};
const evidenceSourceNames: Record<string, string> = {
  url: 'Static URL check', url_analysis: 'Static URL check',
  message_text: 'Message text', image_text: 'Image OCR', pdf_text: 'PDF extraction',
  document_text: 'Document extraction', file_analysis: 'File inspection',
};

function SecurityResultCard({ analysis = EMPTY_ANALYSIS, job, onShowDetails, onRetry, retrying = false }: SecurityResultCardProps) {
  const evidenceId = useId();
  const [detail, setDetail] = useState<Detail | null>(null);
  const [showEvidence, setShowEvidence] = useState(true);
  const file = analysis.file_analysis;
  const security = file?.security_analysis as Record<string, unknown> | undefined;
  const fileLimited = /partial|unsupported|unknown|failed|timeout|incomplete|warning/i.test(
    String(file?.analysis_status ?? '') + ' ' + String(security?.status ?? ''),
  ) || isArchiveInspectionIncomplete(file);
  const state = getResultState(analysis, job, fileLimited, retrying);
  const scanSummary = getAnalysisSummary(analysis);
  const evidence = getResultEvidence(analysis);
  const confidence = normalizeConfidenceAssessment(analysis.confidence_assessment, analysis.threat_assessment?.outcome, analysis);
  const currentStage = state.stages.find((stage) => ['running', 'waiting'].includes(stage.status));
  const explanation = state.active
    ? redactDiagnosticText(currentStage?.detail || currentStage?.label || job?.current_stage || 'Waiting for the security engine.')
    : (state.failed || state.unsupported) && !state.confirmedThreat
      ? redactDiagnosticText(job?.error || analysis.processing_errors?.[0] || String(file?.error || analysis.technical_error || analysis.explanation || 'The inspection could not be completed.'))
      : getArchiveAssessmentExplanation(analysis.threat_assessment?.explanation || analysis.explanation, file,
        analysis.threat_assessment?.outcome) || 'Not enough verified evidence to classify safely.';
  const outcomeHeadline = !state.active && state.confirmedThreat ? 'Threat Detected' : state.headline;
  const outcomeCategory = !state.active && state.confirmedThreat ? analysis.threat_category : undefined;
  const warnings = [...new Map([
    ...(analysis.analysis_limitations ?? []), ...(analysis.processing_errors ?? []),
    ...(analysis.processing_warnings ?? []), ...(analysis.consistency_check?.warnings ?? []),
    analysis.technical_error, file?.error, fileLimited ? security?.message : null, job?.error,
  ].filter((value): value is string => typeof value === 'string' && Boolean(value.trim()))
    .map((value) => [value.trim().toLocaleLowerCase().replace(/\s+/g, ' '), value.trim()])).values()];
  const notice = state.active ? 'Inspection is in progress. Wait for the completed result before opening.'
    : scanSummary.isLog && scanSummary.deterministicStatus === 'completed' && scanSummary.modelStatus !== 'verified'
      ? 'Deterministic log scanning completed. Local AI interpretation is unavailable; recorded findings remain available.'
    : state.partial || state.failed || state.unsupported ? 'Some content could not be inspected. This item has not been cleared as safe.'
      : state.safe ? 'No threat indicators were confirmed in the inspected content. Review the inspection scope.'
        : state.confirmedThreat ? 'Review the recorded indicators before acting on this content.'
          : 'Not enough verified evidence is available. This item has not been cleared as safe.';
  const OutcomeIcon = state.active ? ScanLine : state.safe ? ShieldCheck
    : state.tone === 'threat' ? ShieldAlert : state.failed || state.unsupported ? Info : null;
  const processingLabel = formatAnalysisStatus(state.status, 'Status unavailable');

  return (
    <>
      <section className={`analysis-result-card${scanSummary.isLog ? ' analysis-result-card--log' : ''}`} data-tone={state.tone} data-analysis-id={analysis.analysis_id}
        data-message-id={job?.message_id} aria-label="AI security analysis result" aria-busy={state.active}>
        <div className="analysis-result-art" aria-hidden="true">
          <svg viewBox="0 0 624 140" preserveAspectRatio="none">
            <path d="M240 8C365 10 350 100 480 60S580 48 624 16M246 12C365 14 354 104 484 64S582 52 624 20M252 16C365 18 358 108 488 68S584 56 624 24M0 110H180C260 110 278 75 340 75H624" />
          </svg>
        </div>
        <header className="analysis-result-header">
          <div className="analysis-result-emblem" aria-hidden="true">
            <Shield className="analysis-result-emblem-shield" />
            <span className="analysis-result-emblem-check"><Check /></span>
            <span className="analysis-result-emblem-orbit" />
          </div>
          <div className="analysis-result-brand">
            <h2>Analysis Result</h2>
            <span>AI-powered security analysis by SecureChat AI</span>
          </div>
          <div className="analysis-result-status" role="status">
            {state.active ? <LoaderCircle aria-hidden="true" /> : <Info aria-hidden="true" />}<span>{state.badge}</span>
          </div>
        </header>

        <div className="analysis-result-main">
          <section className="analysis-result-outcome" aria-label="Threat assessment">
            <div className="analysis-result-outcome-icon" aria-hidden="true">
              {OutcomeIcon ? <OutcomeIcon /> : <WarningIcon variant="triangle" />}
            </div>
            <div className="analysis-result-outcome-copy">
              <h3 title={outcomeHeadline}>{outcomeHeadline}</h3>
              {outcomeCategory && outcomeCategory !== outcomeHeadline && <span className="analysis-result-category" title={outcomeCategory}>{outcomeCategory}</span>}
              <p title={explanation}>{explanation}</p>
            </div>
            <span className="analysis-result-sweep" aria-hidden="true" />
          </section>
          <button type="button" className="analysis-result-confidence" aria-label={`Confidence assessment details: ${confidence.score}%. ${confidenceStrength(confidence.score)}. Provisional estimate.`}
            aria-haspopup="dialog" onClick={() => setDetail('confidence')} title={confidence.explanation}>
            <ConfidenceIndicator assessment={confidence} />
            <div className="analysis-result-confidence-copy">
              <span>CONFIDENCE SCORE</span>
              <strong>{confidenceStrength(confidence.score).replace(' classification confidence', '')}</strong>
              <small className="confidence-provisional">Provisional estimate</small>
              <span className="analysis-result-confidence-details">Why this score?<ChevronRight aria-hidden="true" /></span>
            </div>
          </button>
        </div>

        <div className="analysis-result-metrics">
          <Metric label="RISK LEVEL" value={state.risk} icon={<Shield />} onClick={() => setDetail('risk')} />
          <Metric label="PROCESSING" value={processingLabel} icon={<Settings />} variant="processing" onClick={() => setDetail('processing')} />
          <Metric label="ACTION" value={state.action} icon={<FileText />} variant="action" onClick={() => setDetail('action')} />
        </div>

        {scanSummary.isLog && <AnalysisStatusSummary analysis={analysis} />}

        <button type="button" className={`analysis-result-notice ${state.safe ? 'is-clear' : state.active ? 'is-info' : 'is-caution'}`}
          onClick={() => setDetail('warning')} aria-label={`Inspection coverage: ${notice}`}>
          {state.safe ? <ShieldCheck aria-hidden="true" /> : state.active ? <Info aria-hidden="true" /> : <WarningIcon />}
          <span title={notice}>{notice}</span>
        </button>

        <section className="analysis-result-evidence" aria-label={`Evidence found: ${evidence.length} indicators`}>
          <button type="button" className="analysis-result-evidence-toggle" aria-expanded={showEvidence} aria-controls={evidenceId}
            onClick={() => setShowEvidence((current) => !current)}>
            <Database aria-hidden="true" /><span className="analysis-result-evidence-title">Evidence found</span>
            <span className="analysis-result-evidence-count">{evidence.length} {evidence.length === 1 ? 'indicator' : 'indicators'}</span>
            {showEvidence ? <ChevronDown aria-hidden="true" /> : <ChevronRight aria-hidden="true" />}
          </button>
          <div id={evidenceId} className="analysis-result-evidence-list" hidden={!showEvidence}>
            {evidence.length ? evidence.map((item) => (
              <button type="button" className="analysis-result-evidence-item" key={item.id} onClick={() => setDetail(item)}>
                <span className="analysis-result-evidence-item-icon" aria-hidden="true"><Link2 /></span>
                <span className="analysis-result-evidence-item-copy"><strong>{evidenceSourceNames[item.source] ?? item.source.replace(/_/g, ' ')}</strong><span>{item.text}</span></span>
                <ChevronRight aria-hidden="true" className="analysis-result-chevron" />
              </button>
            )) : <p className="analysis-result-empty-evidence">{state.active ? 'Evidence will appear when returned by the engine.' : 'No evidence records were returned by the analysis engine.'}</p>}
          </div>
        </section>

        <footer className="analysis-result-footer">
          {onRetry && <button type="button" className="analysis-result-technical-button" onClick={onRetry} disabled={state.active || retrying}>
            <span>{retrying ? 'Retrying…' : 'Retry Analysis'}</span>
          </button>}
          {analysis.report_id != null ? (
            <Link className="analysis-result-report-button" to={`/reports/${analysis.report_id}`}>
              <FileText aria-hidden="true" /><span>View Full Report</span><ArrowRight aria-hidden="true" />
            </Link>
          ) : onRetry && !state.active && !onShowDetails ? (
            <button className="analysis-result-report-button" type="button" onClick={onRetry} disabled={retrying}>
              <ScanLine aria-hidden="true" /><span>{retrying ? 'Retrying…' : 'Retry analysis'}</span><ArrowRight aria-hidden="true" />
            </button>
          ) : (
            <button className="analysis-result-report-button" type="button" onClick={onShowDetails} disabled={!onShowDetails || state.active}>
              <FileText aria-hidden="true" /><span>{onShowDetails ? 'View Full Analysis' : state.active ? 'Report pending' : 'Report unavailable'}</span><ArrowRight aria-hidden="true" />
            </button>
          )}
          <button type="button" onClick={() => setDetail('technical')} className="analysis-result-technical-button">
            <span>Technical details</span><ChevronRight aria-hidden="true" />
          </button>
        </footer>
      </section>

      <Modal open={detail !== null} onClose={() => setDetail(null)} title={typeof detail === 'object' && detail ? 'Evidence details' : detail ? detailTitles[detail] : undefined} size="lg">
        {detail && <div className="analysis-result-detail-content">
          {detail === 'confidence' && <ConfidenceAssessmentSummary assessment={confidence} outcome={analysis.threat_assessment?.outcome} />}
          {detail === 'risk' && <>
            <TechnicalSection title="Backend risk level"><p>{state.risk}</p></TechnicalSection>
            <TechnicalSection title="Assessment"><p>{outcomeHeadline}</p>{outcomeCategory && <p>{outcomeCategory}</p>}<p>{explanation}</p></TechnicalSection>
            <EvidenceDetails evidence={evidence} />
          </>}
          {(detail === 'processing' || detail === 'warning' || detail === 'technical') && <>
            <TechnicalSection title="Inspection coverage"><p>{notice}</p><p>Processing: {processingLabel}</p></TechnicalSection>
            {!scanSummary.isLog && <AnalysisStatusSummary analysis={analysis} />}
            <TechnicalSection title="Recorded checks">
              {state.stages.length ? <ul className="analysis-result-stage-list">{state.stages.map((stage) => <li key={stage.id}>
                <strong>{stage.label}</strong><span>{formatAnalysisStatus(stage.status)}</span>
                {stage.detail && <p>{redactDiagnosticText(stage.detail)}</p>}
              </li>)}</ul> : <p>No processing stage records were returned.</p>}
            </TechnicalSection>
            <ArchiveInspectionSummary stats={getArchiveInspectionStats(file)} />
            {warnings.length > 0 && <TechnicalSection title="Errors, limitations and unavailable checks"><StringList items={warnings.map(redactDiagnosticText)} /></TechnicalSection>}
            {onRetry && !state.active && <button type="button" className="analysis-result-report-button" onClick={onRetry} disabled={retrying}>{retrying ? 'Retrying…' : 'Retry analysis'}</button>}
          </>}
          {detail === 'action' && <>
            <TechnicalSection title="Recommendation"><p>{state.action}</p></TechnicalSection>
            <TechnicalSection title="Rationale"><p>{explanation}</p><p>{notice}</p></TechnicalSection>
            {analysis.recommended_action && analysis.recommended_action !== state.action && <TechnicalSection title="Recorded recommendation (inspection incomplete)"><p>{analysis.recommended_action}</p></TechnicalSection>}
          </>}
          {typeof detail === 'object' && <>
            <TechnicalSection title="Source"><p>{detail.source}</p></TechnicalSection>
            <TechnicalSection title="Finding"><p>{detail.text}</p><p>Kind: {detail.kind.replace(/_/g, ' ')}</p><p>Severity: {detail.severity || 'Not provided by the engine'}</p></TechnicalSection>
            <TechnicalSection title="Extracted data and provenance"><Diagnostic value={detail.record} /></TechnicalSection>
          </>}
          {detail === 'technical' && <>
            <TechnicalSection title="Persisted analysis"><p>Analysis ID: {analysis.analysis_id ?? 'Not available'} · Report ID: {analysis.report_id ?? 'Not available'}</p><p>Analyzed at: {analysis.analyzed_at ?? 'Not available'}</p>{job && <p>Message ID: {job.message_id} · Job ID: {job.job_id}</p>}</TechnicalSection>
            {analysis.provisional_model_assessment && <TechnicalSection title="Original model assessment (unverified)">
              <p>This records the model output before evidence checks. Its claims do not determine the final verdict or count as verified evidence.</p>
              <Diagnostic value={analysis.provisional_model_assessment} />
            </TechnicalSection>}
            <TechnicalSection title="Confidence score"><ConfidenceIndicator assessment={confidence} compact /><p>{confidence.explanation}</p><p>{confidence.interpretation}</p><p>Method: {confidence.method}</p><p>Calibration: {confidence.calibration_status}</p><Diagnostic value={confidence.components} /><Diagnostic value={confidence.criteria} /></TechnicalSection>
            <EvidenceDetails evidence={evidence} />
            {analysis.detected_urls?.length ? <TechnicalSection title="Detected URLs"><StringList items={analysis.detected_urls} /></TechnicalSection> : null}
            {analysis.url_analysis?.length ? <TechnicalSection title="URL checks"><Diagnostic value={analysis.url_analysis} /></TechnicalSection> : null}
            {file && <TechnicalSection title="File extraction and inspection"><Diagnostic value={omitArchiveSummaryForDisplay(file)} /></TechnicalSection>}
            {analysis.cross_verification && <TechnicalSection title="Cross-evidence verification"><Diagnostic value={analysis.cross_verification} /></TechnicalSection>}
            {analysis.consistency_check && <TechnicalSection title="Consistency validation"><Diagnostic value={analysis.consistency_check} /></TechnicalSection>}
            {analysis.credential_request_evidence && <TechnicalSection title="Credential-request checks"><Diagnostic value={analysis.credential_request_evidence} /></TechnicalSection>}
            {analysis.report_metadata && <TechnicalSection title="Report metadata"><Diagnostic value={analysis.report_metadata} /></TechnicalSection>}
          </>}
        </div>}
      </Modal>
    </>
  );
}

export default memo(SecurityResultCard);

function Metric({ label, value, icon, variant = '', onClick }: { label: string; value: string; icon: ReactNode; variant?: string; onClick: () => void }) {
  return <button type="button" className={`analysis-result-metric ${variant ? `analysis-result-metric-${variant}` : ''}`} onClick={onClick} aria-label={`${label}: ${value}`}>
    <span className="analysis-result-metric-icon" aria-hidden="true">{icon}</span>
    <span className="analysis-result-metric-copy"><span>{label}</span><strong title={value}>{value}</strong></span>
    <ChevronRight aria-hidden="true" className="analysis-result-chevron" />
  </button>;
}

function TechnicalSection({ title, children }: { title: string; children: ReactNode }) {
  return <section className="analysis-result-technical-section"><h4>{title}</h4><div>{children}</div></section>;
}

function Diagnostic({ value }: { value: unknown }) {
  return <pre>{JSON.stringify(redactDiagnosticValue(value), null, 2)}</pre>;
}

function StringList({ items }: { items: string[] }) {
  return <ul>{items.map((item, index) => <li key={`${item}-${index}`}>{item}</li>)}</ul>;
}

function EvidenceDetails({ evidence }: { evidence: ResultEvidence[] }) {
  return <TechnicalSection title="Supporting evidence">{evidence.length ? <ul>{evidence.map((item) => <li key={item.id}><strong>{item.source}: </strong>{item.text}</li>)}</ul> : <p>No supporting evidence records were returned.</p>}</TechnicalSection>;
}
