import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { posix } from 'node:path';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { StaticRouter } from 'react-router-dom';
import ts from 'typescript';

const modules = new Map();
async function moduleUrl(path) {
  if (modules.has(path)) return modules.get(path);
  const extension = path.startsWith('components/') ? 'tsx' : 'ts';
  const source = await readFile(new URL(`../src/${path}.${extension}`, import.meta.url), 'utf8');
  let code = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022, jsx: ts.JsxEmit.ReactJSX } }).outputText
    .replace('import.meta.env.VITE_API_BASE_URL', "''")
    .replace(/import ['"][^'"]+\.css['"];?/g, '');
  for (const match of code.matchAll(/from ['"]([^'"]+)['"]/g)) {
    if (!match[1].startsWith('@/') && !match[1].startsWith('.')) {
      code = code.replaceAll(match[0], `from '${import.meta.resolve(match[1])}'`);
      continue;
    }
    const target = match[1].startsWith('@/') ? match[1].slice(2)
      : posix.join(posix.dirname(path), match[1]);
    code = code.replaceAll(match[0], `from '${await moduleUrl(target)}'`);
  }
  const url = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
  modules.set(path, url);
  return url;
}
const { getAnalysisSummary, analysisRetryFailure } = await import(await moduleUrl('utils/analysisSummary'));
const { retryReportAnalysis } = await import(await moduleUrl('services/reportAnalysisService'));
const { getResultState } = await import(await moduleUrl('utils/analysisResult'));
const { getReportPresentation } = await import(await moduleUrl('utils/reportPresentation'));
const { default: AnalysisStatusSummary } = await import(await moduleUrl('components/analysis/AnalysisStatusSummary'));
const { default: SecurityResultCard } = await import(await moduleUrl('components/chat/SecurityResultCard'));
const { default: ReportDetails } = await import(await moduleUrl('components/reports/ReportDetails'));
const { default: AnalysisOutcomeCard } = await import(await moduleUrl('components/analysis/AnalysisOutcomeCard'));
const { chatService } = await import(await moduleUrl('services/chatService'));
const { buildReportHtml } = await import(await moduleUrl('utils/reportExport'));
const original = { fetch: globalThis.fetch, window: globalThis.window, localStorage: globalThis.localStorage };
const target = new EventTarget();
Object.assign(target, { setTimeout, clearTimeout });
globalThis.window = target;
globalThis.localStorage = { getItem: () => 'test-session' };
test.after(() => Object.assign(globalThis, original));
const json = (body) => new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
const report = { report_id: 266, analysis_id: 266, message_id: 257 };
const result = { analysis_id: 266, report_id: 266, analysis_status: 'completed',
  llm_analysis: { analysis_status: 'complete', explanation: 'Recorded observations require review.' },
  cross_verification: { normalized_evidence: [], findings: [] } };
const message = (analysis) => ({ message_id: 257, chat_id: 1, sender_id: 2, message_text: '', sent_at: '2026-10-26 04:20:45', ai_analysis: analysis });

// Read actual rendered card children without depending on the JSX source. The
// decorative art is positioned separately and does not consume a layout row.
function cardLayoutClasses(html) {
  const start = html.indexOf('<section class="analysis-result-card');
  assert.notEqual(start, -1, 'Expected a rendered result card');
  const children = [];
  const voidTags = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  let depth = 0;
  for (const match of html.slice(start).matchAll(/<\/?([a-z][\w:-]*)\b[^>]*>/gi)) {
    const tag = match[0];
    if (tag.startsWith('</')) {
      depth -= 1;
      if (!depth) break;
      continue;
    }
    if (depth === 1) {
      const classes = tag.match(/\bclass="([^"]*)"/)?.[1].split(/\s+/) ?? [];
      if (!classes.includes('analysis-result-art')) children.push(classes[0]);
    }
    if (!voidTags.has(match[1].toLowerCase()) && !tag.endsWith('/>')) depth += 1;
  }
  return children;
}

test('completed scoped document, PDF and archive results retain Low risk and coverage notes across saved views', async () => {
  const note = 'The configured inspection does not interpret non-text visual content or decode QR codes.';
  const explanation = 'No configured threat indicators were identified in the inspected document content. This scoped Low-risk result does not establish attachment safety.';
  const baseAssessment = { outcome: 'No Threat Detected', risk_level: 'Low', scope: 'inspected_document_content',
    inspection_scope: 'document_text_and_embedded_image_ocr', attachment_safety: 'not_assessed',
    analysis_status: 'completed_with_warnings', recommended_action: 'Review Inspected Scope', explanation };
  for (const format of ['odt', 'docx', 'doc', 'pdf', 'rar']) {
    const assessment = { ...baseAssessment, scope: format === 'rar' ? 'inspected_archive_content' : 'inspected_document_content' };
    const analysis = { analysis_status: 'completed_with_warnings', threat_assessment: assessment,
      deterministic_analysis_status: 'completed', model_verification_status: 'verified', processing_warnings: [note],
      processing_errors: [], analysis_limitations: [], consistency_check: { is_consistent: true, warnings: [] },
      llm_analysis: { analysis_status: 'complete', threat_category: 'No Threat Detected', risk_level: 'Low',
        confidence: null, explanation, recommended_action: 'Review Inspected Scope' },
      file_analysis: { category: format === 'rar' ? 'archive' : format === 'pdf' ? 'pdf' : 'document', analysis_status: 'analyzed', content_extraction_status: 'extracted',
        ...(format === 'rar' ? { security_analysis: { archive_format: 'rar', regular_file_members_count: 1,
          members_extracted_count: 1, members_inspected_count: 1, members_incomplete_count: 0,
          members_encrypted_count: 0, members_unsupported_count: 0, members_skipped_count: 0,
          members_failed_count: 0, member_count_known: true } } : {}),
        file_info: { filename: `meeting.${format}` }, extracted_text: 'Routine academic meeting minutes.',
        content_extraction_details: { status: 'extracted', text_extraction_status: 'extracted',
          ...(['odt', 'rar'].includes(format) ? { configured_inspection_complete: true } : {}), character_truncated: false,
          inspection_scope: 'document_text_and_embedded_image_ocr', ocr_status: 'completed', coverage_notes: [note] } },
      cross_verification: { normalized_evidence: [], findings: [] } };
    globalThis.fetch = async () => json({ chat_id: 1, messages: [message(analysis)] });
    const messages = await chatService.getMessages(1, { force: true });
    const mapped = messages[0].analysis;
    const state = getResultState(mapped);
    assert.equal(state.headline, 'No Threat Detected', format);
    assert.equal(state.risk, 'Low', format);
    assert.equal(state.status, 'completed_with_warnings', format);
    assert.equal(state.action, 'Review Inspected Scope', format);
    assert.equal(getResultState({ ...mapped, recommended_action: 'May Open' }).action, 'Review Inspected Scope', format);
    assert.equal(state.partial, false, format);
    const saved = { ...report, analysis_status: analysis.analysis_status, threat_assessment: assessment,
      threat_category: 'No Threat Detected', risk_level: 'Low', analysis_result: analysis, explanation };
    const view = getReportPresentation(saved);
    assert.equal(view.outcome, state.headline, format);
    assert.equal(view.incomplete, false, format);
    assert.deepEqual(view.warnings, [note], format);
    const card = renderToStaticMarkup(React.createElement(SecurityResultCard, { analysis: mapped }));
    const details = renderToStaticMarkup(React.createElement(ReportDetails, { report: saved, onDelete: () => {} }));
    const outcomeCard = renderToStaticMarkup(React.createElement(AnalysisOutcomeCard, {
      outcome: assessment.outcome, riskLevel: 'Low', processingStatus: analysis.analysis_status,
      recommendedAction: assessment.recommended_action, warnings: [note], scopedDocumentComplete: true }));
    const exported = buildReportHtml(saved);
    const inspectionScope = renderToStaticMarkup(React.createElement(AnalysisStatusSummary, { analysis: mapped }));
    for (const html of [card, details, outcomeCard, exported]) {
      assert.match(html, /No Threat Detected/, format);
      assert.match(html, /Review Inspected Scope/, format);
      assert.doesNotMatch(html, /Some analysis steps did not complete|Partially Analyzed|May Open/, format);
      assert.match(html, /0%/, format);
    }
    assert.match(card, /aria-label="Inspection coverage:[^"]*Review the inspection scope/i, format);
    for (const html of [inspectionScope, details, exported]) assert.match(html, /QR codes/, format);
    assert.match(outcomeCard, /Analysis limitations \(1\)/, format);
    assert.match(card, /0 indicators/, format);
    assert.match(details, /0 distinct findings/, format);
    for (const change of [
      { analysis_limitations: ['Some content was omitted.'] },
      { processing_errors: ['OCR failed.'] },
      { processing_warnings: ['A security check failed.'] },
      { model_verification_status: 'timed_out' },
      { technical_error: 'An inspection error occurred.' },
      { threat_assessment: { ...assessment, analysis_status: 'incomplete' } },
      { llm_analysis: { ...analysis.llm_analysis, analysis_status: 'incomplete' } },
      { file_analysis: { ...analysis.file_analysis, analysis_status: 'partial' } },
      { file_analysis: { ...analysis.file_analysis, content_extraction_status: 'partial' } },
      { file_analysis: { ...analysis.file_analysis, content_extraction_details: { ...analysis.file_analysis.content_extraction_details, status: 'partial' } } },
      { file_analysis: { ...analysis.file_analysis, content_extraction_details: { ...analysis.file_analysis.content_extraction_details, limitation: 'An embedded object was omitted.' } } },
      { file_analysis: { ...analysis.file_analysis, content_extraction_details: { ...analysis.file_analysis.content_extraction_details, character_truncated: true } } },
      { file_analysis: { ...analysis.file_analysis, content_extraction: { status: 'partial' } } },
      { file_analysis: { ...analysis.file_analysis, content_extraction_details: { ...analysis.file_analysis.content_extraction_details, configured_inspection_complete: false } } },
      ...(format === 'rar' ? [
        { file_analysis: { ...analysis.file_analysis, security_analysis: { ...analysis.file_analysis.security_analysis, members_inspected_count: 0 } } },
        { file_analysis: { ...analysis.file_analysis, security_analysis: { ...analysis.file_analysis.security_analysis, members_extracted_count: 0 } } },
        { file_analysis: { ...analysis.file_analysis, security_analysis: { ...analysis.file_analysis.security_analysis, analysis_status: 'partial' } } },
        { file_analysis: { ...analysis.file_analysis, security_analysis: { ...analysis.file_analysis.security_analysis, container_password_required: true } } },
        { file_analysis: { ...analysis.file_analysis, security_analysis: { ...analysis.file_analysis.security_analysis, member_count_known: false } } },
        { file_analysis: { ...analysis.file_analysis, security_analysis: { ...analysis.file_analysis.security_analysis, members_inspected_count: undefined } } },
        { file_analysis: { ...analysis.file_analysis, content_extraction_details: { ...analysis.file_analysis.content_extraction_details, configured_inspection_complete: undefined } } },
      ] : []),
    ]) {
      const limited = { ...analysis, ...change };
      assert.equal(getReportPresentation({ ...saved, threat_assessment: limited.threat_assessment, analysis_result: limited }).outcome, 'Unable to Determine', `${format}: ${JSON.stringify(change)}`);
      globalThis.fetch = async () => json({ chat_id: 1, messages: [message(limited)] });
      const [limitedMessage] = await chatService.getMessages(1, { force: true });
      assert.equal(getResultState(limitedMessage.analysis).safe, false, `${format}: ${JSON.stringify(change)}`);
    }
  }
});

test('document cards retain controls and confidence details within the established layout rows', () => {
  const expectedRows = ['analysis-result-header', 'analysis-result-main', 'analysis-result-metrics',
    'analysis-result-notice', 'analysis-result-evidence', 'analysis-result-footer'];
  const finding = { id: 'credential-request', source: 'document', kind: 'credential_request', severity: 'High',
    matched_evidence: 'Send your current password and one-time code immediately.' };
  for (const [status, outcome, risk, findings, expectedStatus] of [
    ['completed', 'No Threat Detected', 'Low', [], 'ANALYSIS COMPLETE'],
    ['partial', 'Threat Detected', 'High', [finding], 'PARTIAL ANALYSIS'],
    ['failed', 'Unable to Determine', 'Undetermined', [], 'ANALYSIS FAILED'],
  ]) {
    const analysis = { analysis_id: 41, report_id: 903, processing_status: status,
      analysis_status: status === 'failed' ? 'incomplete' : 'complete',
      threat_category: outcome === 'Threat Detected' ? 'Credential Theft' : 'Unknown',
      threat_assessment: { outcome, risk_level: risk, recommended_action: outcome === 'No Threat Detected' ? 'Review Inspected Scope' : 'Cannot Determine Safely' },
      processing_errors: status === 'failed' ? ['OCR failed: original text remains uninspected.'] : [],
      file_analysis: { category: 'document', analysis_status: status === 'completed' ? 'analyzed' : status,
        content_extraction_details: { text_extraction_status: status === 'completed' ? 'extracted' : 'partial',
          ocr_status: status === 'failed' ? 'failed' : 'not_applicable',
          coverage_notes: ['The configured inspection does not decode QR codes.'] } },
      cross_verification: { normalized_evidence: findings } };
    const card = renderToStaticMarkup(React.createElement(StaticRouter, { location: '/unknown/1' },
      React.createElement(SecurityResultCard, { analysis, onRetry: () => {}, onShowDetails: () => {} })));
    assert.deepEqual(cardLayoutClasses(card), expectedRows, status);
    assert.doesNotMatch(card, /class="analysis-status-summary"/, status);
    assert.match(card, new RegExp(expectedStatus), status);
    assert.match(card, new RegExp(`RISK LEVEL: ${risk}`), status);
    assert.match(card, new RegExp(`Evidence found: ${findings.length} indicators`), status);
    assert.match(card, /Confidence score: 0%/, status);
    assert.match(card, /historical score not recorded/, status);
    assert.match(card, /<button[^>]*aria-label="Confidence assessment details: 0%\.[^"]*"[^>]*aria-haspopup="dialog"/, status);
    assert.match(card, /Why this score\?/, status);
    assert.match(card, /Retry Analysis/, status);
    assert.match(card, /href="\/reports\/903"/, status);
    assert.match(card, /View Full Report/, status);
    assert.match(card, /Technical details/, status);
    assert.match(card, /aria-label="Inspection coverage:/, status);
    if (findings.length) assert.match(card, /Send your current password and one-time code immediately/);
    if (status === 'failed') {
      assert.match(card, /OCR failed: original text remains uninspected/);
      assert.doesNotMatch(card, /No Threat Detected/);
    }
  }
});

test('partial archive findings retain their saved positive outcome, category and scoped explanation in chat, report and export', async () => {
  const explanation = 'Source-linked findings match configured attack-alert rules. These recorded log observations do not confirm compromise or establish attachment safety.';
  const assessment = { outcome: 'Threat Detected', risk_level: 'Medium', analysis_status: 'partial',
    recommended_action: 'Do Not Open Until Verified' };
  const finding = { id: 'archive-alert', source: 'file', kind: 'security_log_indicator', severity: 'Medium',
    matched_evidence: 'Recorded network-scan alert', provenance: [{ source: 'file', container_sha256: 'archive', file_sha256: 'member' }] };
  for (const modelStatus of ['verified', 'timed_out']) {
    const analysis = { analysis_status: 'partial', threat_assessment: assessment,
      deterministic_analysis_status: 'partial', model_verification_status: modelStatus,
      llm_analysis: { analysis_status: modelStatus === 'verified' ? 'complete' : 'incomplete',
        threat_category: 'Suspicious File', risk_level: 'Medium', explanation },
      file_analysis: { category: 'archive', analysis_status: 'partial', file_info: { filename: 'recorded-alerts.zip' },
        security_analysis: { archive_format: 'ZIP archive', regular_file_members_count: 2,
          members_inspected_count: 1, members_incomplete_count: 1 } },
      cross_verification: { normalized_evidence: [finding], findings: [] } };
    globalThis.fetch = async () => json({ chat_id: 1, messages: [message(analysis)] });
    const [mappedMessage] = await chatService.getMessages(1, { force: true });
    const mapped = mappedMessage.analysis;
    assert.deepEqual(mapped.threat_assessment, assessment);
    assert.equal(getResultState(mapped).tone, 'suspicious');
    assert.equal(getResultState(mapped).safe, false);
    const saved = { ...report, analysis_status: 'partial', threat_assessment: assessment,
      threat_category: 'Suspicious File', analysis_result: analysis, explanation };
    const view = getReportPresentation(saved);
    assert.equal(view.outcome, assessment.outcome);
    assert.equal(view.action, assessment.recommended_action);
    assert.equal(view.explanation, explanation);
    assert.equal(view.incomplete, true);
    const card = renderToStaticMarkup(React.createElement(SecurityResultCard, { analysis: mapped }));
    assert.match(card, /<h3[^>]*>Threat Detected<\/h3>/);
    assert.match(card, />Suspicious File<\/span>/);
    for (const html of [card,
      renderToStaticMarkup(React.createElement(ReportDetails, { report: saved, onDelete: () => {} })),
      buildReportHtml(saved)]) {
      assert.match(html, /Threat Detected/);
      assert.match(html, /Medium/);
      assert.match(html, /Source-linked findings match configured attack-alert rules/);
      assert.match(html, /do not confirm compromise or establish attachment safety/);
      assert.match(html, /Partially Analyzed|not been cleared as safe|incomplete/i);
      assert.doesNotMatch(html, /settled threat assessment|May Open|No Threat Detected/);
    }
  }
});

test('metadata-only archives preserve the canonical undetermined recommendation across chat, report and export', async () => {
  const assessment = { outcome: 'Unable to Determine', risk_level: 'Undetermined', analysis_status: 'partial',
    recommended_action: 'Cannot Determine Safely' };
  for (const format of ['RAR', '7z']) {
    const analysis = { analysis_status: 'partial', threat_assessment: assessment,
      llm_analysis: { analysis_status: 'complete', threat_category: 'No Threat Detected', explanation: 'The file looks clean.' },
      file_analysis: { category: 'archive', analysis_status: 'partial', file_info: { filename: `document.${format}` },
        security_analysis: { archive_format: format, content_inspection: 'metadata_only',
          regular_file_members_count: 1, members_inspected_count: 0, members_unsupported_count: 1 } },
      cross_verification: { normalized_evidence: [], findings: [] } };
    globalThis.fetch = async () => json({ chat_id: 1, messages: [message(analysis)] });
    const [mappedMessage] = await chatService.getMessages(1, { force: true });
    const saved = { ...report, analysis_status: 'partial', threat_assessment: assessment, analysis_result: analysis };
    const view = getReportPresentation(saved);
    assert.equal(view.outcome, 'Unable to Determine');
    assert.equal(view.risk, 'Undetermined');
    assert.equal(view.action, assessment.recommended_action);
    assert.equal(view.incomplete, true);
    for (const html of [renderToStaticMarkup(React.createElement(SecurityResultCard, { analysis: mappedMessage.analysis })),
      renderToStaticMarkup(React.createElement(ReportDetails, { report: saved, onDelete: () => {} })),
      buildReportHtml(saved)]) {
      assert.match(html, /Unable to Determine/);
      assert.match(html, /Cannot Determine Safely/);
      // Raw technical evidence may retain an earlier model opinion; it must
      // never become the displayed assessment, explanation or recommendation.
      const presentation = html.replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, '');
      assert.doesNotMatch(presentation, /No Threat Detected|May Open|looks clean/);
    }
  }
});

test('one log retains distinct findings, event counts, severity and model failure independently', () => {
  const canonical = Array.from({ length: 35 }, (_, index) => ({
    id: `log-${index}`, kind: 'security_log_indicator', source: 'file', severity: 'Medium',
    recorded_severity: ['CRITICAL'], provenance: [{ source: 'file', file_sha256: 'one-artifact' }],
  }));
  const summary = getAnalysisSummary({ deterministic_analysis_status: 'completed', model_verification_status: 'timed_out',
    file_analysis: { log_analysis: { status: 'completed', parsed_event_count: 389, event_counts: { AUTH_FAILURE: 44 } } },
    processing_errors: ['Local model read timed out'], cross_verification: { normalized_evidence: [...canonical, canonical[0], { id: 'claim', source: 'llm', severity: 'Critical' }] },
    confidence_assessment: { criteria: { direct_deterministic_support: false, independent_cross_source_corroboration: true } },
  });
  assert.equal(summary.uniqueFindings, 35);
  assert.equal(summary.parsedEvents, 389);
  assert.equal(summary.highestSeverity, 'Medium');
  assert.equal(summary.highestObservedSeverity, 'Critical');
  assert.equal(summary.independentSources, 1);
  assert.equal(summary.corroboration, false);
  assert.equal(summary.deterministicStatus, 'completed');
  assert.equal(summary.modelStatus, 'timed_out');
  assert.deepEqual(summary.eventCounts, [['AUTH_FAILURE', 44]]);
  assert.match(summary.partialReason, /read timed out/);
});

test('successful document OCR with a supported lure remains a completed threat despite coverage notes', () => {
  const note = 'The configured inspection does not interpret non-text visual content or decode QR codes.';
  const assessment = { outcome: 'Threat Detected', risk_level: 'Medium', scope: 'observed_document_content',
    attachment_safety: 'not_assessed', analysis_status: 'completed_with_warnings',
    recommended_action: 'Do Not Open Until Verified' };
  const finding = { id: 'delivery-lure', source: 'document', kind: 'delivery_payment_lure',
    rule_id: 'document.delivery_payment_lure', matched_evidence: 'Pay the parcel fee today.', severity: 'Medium' };
  const analysis = { analysis_status: 'completed_with_warnings', processing_status: 'completed_with_warnings',
    threat_category: 'Phishing', threat_assessment: assessment, processing_warnings: [note], model_verification_status: 'verified',
    llm_analysis: { analysis_status: 'complete' }, cross_verification: { normalized_evidence: [finding] },
    file_analysis: { category: 'document', analysis_status: 'analyzed', content_extraction_status: 'extracted',
      content_extraction_details: { status: 'extracted', text_extraction_status: 'extracted', ocr_status: 'completed',
        configured_inspection_complete: true, coverage_notes: [note] } } };
  const saved = { ...report, threat_category: 'Phishing', risk_level: 'Medium', threat_assessment: assessment,
    analysis_status: 'completed_with_warnings', analysis_result: analysis };
  const state = getResultState(analysis);
  const view = getReportPresentation(saved);
  assert.equal(state.headline, 'Phishing');
  assert.equal(state.partial, false);
  assert.equal(state.safe, false);
  assert.equal(view.incomplete, false);
  assert.equal(view.outcome, 'Threat Detected');
  assert.equal(view.risk, 'Medium');
  assert.deepEqual(view.warnings, [note]);
  const details = renderToStaticMarkup(React.createElement(ReportDetails, { report: saved, onDelete: () => {} }));
  const exported = buildReportHtml(saved);
  for (const html of [details, exported]) {
    assert.match(html, /Threat Detected/);
    assert.match(html, /QR codes/);
    assert.match(html, /Do Not Open Until Verified/);
    assert.doesNotMatch(html, /Some analysis steps did not complete|Some analysis steps or attachment content could not be fully inspected|May Open/);
  }
  const compact = { ...saved, processing_warnings: [note], analysis_result: { analysis_status: analysis.analysis_status,
    model_verification_status: 'verified', llm_analysis: analysis.llm_analysis, file_analysis: analysis.file_analysis } };
  assert.equal(getReportPresentation(compact).incomplete, false);
  assert.equal(getReportPresentation({ ...compact, processing_warnings: ['OCR did not complete.'] }).incomplete, true);
  for (const field of ['partial', 'failed', 'unsupported']) {
    const limited = { ...saved, analysis_result: { ...analysis, file_analysis: { ...analysis.file_analysis, analysis_status: field } } };
    assert.equal(getReportPresentation(limited).incomplete, true);
    assert.equal(getReportPresentation(limited).outcome, 'Threat Detected');
  }
});

test('recorded severity uses valid source labels without replacing rule severity or accepting model claims', () => {
  for (const [labels, expected] of [
    [[' informational ', 'INFO'], 'Info'], [['warn', 'WARNING', 'Low'], 'Warning'],
    [['HIGH', ' medium '], 'High'], [['Critical', 'HIGH'], 'Critical'],
    [['emergency', '', 100, null], null],
  ]) {
    const summary = getAnalysisSummary({ cross_verification: { normalized_evidence: [
      { id: 'event', source: 'file', severity: 'Low', recorded_severity: labels },
      { id: 'claim', source: 'llm', severity: 'Critical', recorded_severity: ['Critical'] },
    ] }, confidence_assessment: { criteria: { highest_observed_severity: 'Critical' } } });
    assert.equal(summary.highestObservedSeverity, expected);
    assert.equal(summary.highestSeverity, 'Low');
  }
});

test('historical severity falls back to backend criteria only when canonical evidence is absent', () => {
  const legacy = { confidence_assessment: { criteria: { highest_supported_severity: 'Medium', highest_observed_severity: 'CRITICAL' } } };
  assert.equal(getAnalysisSummary(legacy).highestObservedSeverity, 'Critical');
  assert.equal(getAnalysisSummary(legacy).highestSeverity, 'Medium');
  const canonicalEmpty = getAnalysisSummary({ ...legacy, cross_verification: { normalized_evidence: [] } });
  assert.equal(canonicalEmpty.highestObservedSeverity, null);
  assert.equal(canonicalEmpty.highestSeverity, null);
});

test('saved document evidence retains its severity and unique counts across summary, chat and report', () => {
  const finding = {
    id: 'delivery-fee-evidence', kind: 'delivery_payment_lure', source: 'document',
    extraction_method: 'document_text_extractor', rule_id: 'document.delivery_payment_lure',
    severity: 'Medium', source_modality: 'extracted_text', source_location: 'Document paragraph 2',
    matched_evidence: 'Pay the handling fee within 24 hours to arrange delivery.',
    compromise_confirmed: false, provenance: [{ source: 'document', file_sha256: 'one-document' }],
  };
  const explanation = 'The delivery notice combines an urgent deadline with a handling-fee request. This supports a phishing-lure assessment; compromise is unconfirmed.';
  const assessment = { outcome: 'Threat Detected', risk_level: 'Medium', threat_category: 'Phishing',
    compromise_confirmed: false, explanation, recommended_action: 'Verify delivery through the carrier independently.' };
  const analysis = {
    analysis_status: 'completed_with_warnings', processing_status: 'completed_with_warnings',
    deterministic_analysis_status: 'completed', model_verification_status: 'verified',
    threat_assessment: assessment, threat_category: 'Phishing', explanation,
    llm_analysis: { analysis_status: 'complete', threat_category: 'Phishing', confidence: null, explanation },
    confidence_assessment: { score: null, criteria: { direct_finding_count: 1,
      highest_supported_severity: 'Medium', highest_observed_severity: 'Medium',
      independent_source_count: 1, independent_cross_source_corroboration: false } },
    cross_verification: { normalized_evidence: [finding, finding,
      { id: 'model-opinion', source: 'llm', severity: 'Critical', recorded_severity: ['Critical'] }] },
  };
  const summary = getAnalysisSummary(analysis);
  assert.equal(summary.uniqueFindings, 1);
  assert.equal(summary.highestSeverity, 'Medium');
  assert.equal(summary.highestObservedSeverity, 'Medium');
  assert.equal(summary.independentSources, 1);
  assert.equal(summary.corroboration, false);
  assert.equal(summary.isLog, false);
  const card = renderToStaticMarkup(React.createElement(SecurityResultCard, { analysis, onShowDetails: () => {} }));
  assert.match(card, />Phishing</);
  assert.match(card, /RISK LEVEL: Medium/);
  assert.match(card, /1 indicator/);
  assert.match(card, /Pay the handling fee within 24 hours to arrange delivery/);
  assert.doesNotMatch(card, /No Threat Detected|May Open/);
  assert.match(card, /Confidence score: 0%/);
  const saved = { ...report, report_number: 128, sender_id: 2, sender_status: 'unknown_sender',
    analysis_date: '2026-10-27', analysis_time: '08:18:28', expires_at: '2026-11-26 08:18:28',
    threat_category: 'Phishing', risk_level: 'Medium', threat_assessment: assessment,
    analysis_status: 'completed_with_warnings', analysis_result: analysis, explanation };
  assert.equal(getReportPresentation(saved).confidence.score, 0);
  const details = renderToStaticMarkup(React.createElement(ReportDetails, { report: saved, onDelete: () => {} }));
  assert.match(details, /Phishing/);
  assert.match(details, /Medium/);
  assert.match(details, /Pay the handling fee within 24 hours to arrange delivery/);
  assert.match(details, /compromise is unconfirmed/);
  assert.doesNotMatch(details, /No Threat Detected|May Open/);
  assert.match(details, /Confidence score: 0%/);
});

test('mixed document and log observations keep log recorded severity separate from configured risk', () => {
  const summary = getAnalysisSummary({ cross_verification: { normalized_evidence: [
    { id: 'document', kind: 'delivery_payment_lure', source: 'document', severity: 'Medium',
      provenance: [{ source: 'document', file_sha256: 'document' }] },
    { id: 'log', kind: 'security_log_indicator', source: 'file', severity: 'High', recorded_severity: ['Info'],
      provenance: [{ source: 'file', file_sha256: 'log' }] },
  ] } });
  assert.equal(summary.uniqueFindings, 2);
  assert.equal(summary.highestSeverity, 'High');
  assert.equal(summary.highestObservedSeverity, 'Medium');
  assert.equal(summary.independentSources, 2);
  assert.equal(summary.corroboration, false);
});

test('archive child findings retain their identities without claiming independent corroboration', () => {
  const summary = getAnalysisSummary({
    confidence_assessment: { criteria: { independent_cross_source_corroboration: false } },
    cross_verification: { normalized_evidence: [
      { id: 'log-alert', source: 'file', kind: 'security_log_indicator', severity: 'Medium', recorded_severity: ['CRITICAL'],
        provenance: [{ source: 'file', file_sha256: 'child-log', container_sha256: 'UPLOADED-ZIP', archive_member: 'vpn_access.log' }] },
      { id: 'csv-static', source: 'file', severity: 'Medium',
        provenance: [{ source: 'file', file_sha256: 'child-csv', container_sha256: 'uploaded-zip', archive_member: 'urls.csv' }] },
    ] },
  });
  assert.equal(summary.uniqueFindings, 2);
  assert.equal(summary.highestObservedSeverity, 'Critical');
  assert.equal(summary.independentSources, 1);
  assert.equal(summary.corroboration, false);
});

test('summary renders recorded severity separately from rule severity and retains the compromise limitation', () => {
  const html = renderToStaticMarkup(React.createElement(AnalysisStatusSummary, { analysis: {
    file_analysis: { log_analysis: { parsed_event_count: 1, status: 'completed' } },
    cross_verification: { normalized_evidence: [{ id: 'alert', source: 'file', severity: 'Medium', recorded_severity: ['CRITICAL'] }] },
  } }));
  assert.match(html, /Highest rule severity<\/dt><dd>Medium/);
  assert.match(html, /Highest recorded severity<\/dt><dd>Critical/);
  assert.match(html, /do not establish compromise or attachment safety/);
});

test('scoped suspicious log assessment renders in existing chat and report components without granting clearance', () => {
  const explanation = 'The source records a data-exfiltration alert. Verify the gateway record and investigate the reported destination; compromise is unconfirmed.';
  const assessment = { outcome: 'Threat Detected', risk_level: 'Critical', threat_category: 'Suspicious Log Activity',
    scope: 'reported_log_activity', compromise_confirmed: false, explanation,
    recommended_action: 'Review the recorded alerts with the VPN gateway owner.' };
  const analysis = { processing_status: 'completed_with_warnings', analysis_status: 'completed_with_warnings',
    threat_category: 'Suspicious Log Activity', threat_assessment: assessment, explanation,
    deterministic_analysis_status: 'completed', model_verification_status: 'verified',
    llm_analysis: { analysis_status: 'complete', threat_category: 'Suspicious Log Activity', explanation },
    confidence_assessment: { score: null, explanation: 'Source-linked deterministic findings support suspicious recorded activity; no calibrated confidence is available.' },
    file_analysis: { analysis_status: 'analyzed', log_analysis: { parsed_event_count: 389, status: 'completed' } },
    cross_verification: { normalized_evidence: [{ id: 'alert', source: 'file', severity: 'Critical', recorded_severity: ['CRITICAL'],
      kind: 'security_log_indicator', matched_evidence: 'Source-linked recorded data-exfiltration alert', provenance: [] }] },
  };
  const state = getResultState(analysis);
  assert.equal(state.headline, 'Suspicious Log Activity');
  assert.equal(state.risk, 'Critical');
  assert.equal(state.safe, false);
  const card = renderToStaticMarkup(React.createElement(SecurityResultCard, { analysis, onShowDetails: () => {} }));
  assert.match(card, />Suspicious Log Activity</);
  assert.deepEqual(cardLayoutClasses(card), ['analysis-result-header', 'analysis-result-main', 'analysis-result-metrics',
    'analysis-status-summary', 'analysis-result-notice', 'analysis-result-evidence', 'analysis-result-footer']);
  assert.equal(card.match(/class="analysis-status-summary"/g)?.length, 1);
  assert.match(card, /Highest recorded severity<\/dt><dd>Critical/);
  assert.match(card, /compromise is unconfirmed/);
  assert.doesNotMatch(card, /May Open|No Threat Detected/);
  assert.match(card, /Confidence score: 0%/);
  const saved = { ...report, report_number: 124, sender_id: 2, sender_status: 'unknown_sender',
    analysis_date: '2026-10-26', analysis_time: '14:09:50', expires_at: '2026-11-25 04:20:45',
    threat_category: 'Suspicious Log Activity', risk_level: 'Critical', threat_assessment: assessment,
    analysis_status: 'completed_with_warnings', analysis_result: analysis, explanation };
  const view = getReportPresentation(saved);
  assert.equal(view.outcome, 'Threat Detected');
  assert.equal(view.category, 'Suspicious Log Activity');
  assert.equal(view.risk, 'Critical');
  assert.equal(view.confidence.score, 0);
  const details = renderToStaticMarkup(React.createElement(ReportDetails, { report: saved, onDelete: () => {} }));
  assert.match(details, /Suspicious Log Activity/);
  assert.match(details, /Highest recorded severity<\/dt><dd>Critical/);
  assert.match(details, /compromise is unconfirmed/);
  assert.doesNotMatch(details, /May Open|No Threat Detected/);
  assert.match(details, /Confidence score: 0%/);
});

test('report retry posts the source message and reloads the same permanent report', async () => {
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push([new URL(url).pathname, options.method]);
    if (url.endsWith('/settings/application')) return json({ analysis_request_timeout_seconds: 630 });
    if (url.endsWith('/messages/257/analysis/refresh')) return json(message(result));
    if (url.endsWith('/reports/266')) return json({ ...report, analysis_result: result });
    throw new Error(`Unexpected request ${url}`);
  };
  const response = await retryReportAnalysis(report);
  assert.equal(response.report.report_id, 266);
  assert.equal(response.error, null);
  assert.deepEqual(requests, [['/settings/application', 'GET'], ['/messages/257/analysis/refresh', 'POST'], ['/reports/266', 'GET']]);
});

test('failed retries expose attempt failure while preserving the saved report', async () => {
  globalThis.fetch = async (url) => url.endsWith('/messages/257/analysis/refresh')
    ? json(message({ ...result, refresh_attempt: { status: 'failed', error: 'Previous evidence preserved.' } }))
    : json({ ...report, analysis_result: result });
  const response = await retryReportAnalysis(report);
  assert.equal(response.error, 'Previous evidence preserved.');
  assert.equal(response.report.analysis_id, 266);
  assert.match(analysisRetryFailure({ processing_status: 'partial' }), /incomplete/);
});

test('missing source and changed report association cannot retry or replace another report', async () => {
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; return json(message({ ...result, report_id: 999 })); };
  await assert.rejects(retryReportAnalysis({ report_id: 266 }), /source message is unavailable/);
  assert.equal(calls, 0);
  await assert.rejects(retryReportAnalysis(report), /does not belong/);
  assert.equal(calls, 1);
});
