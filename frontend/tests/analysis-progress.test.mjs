import assert from 'node:assert/strict';
import { readFile, unlink, writeFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { join, posix } from 'node:path';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

const sourcePath = fileURLToPath(
  new URL('../src/components/chat/AnalysisProgress.tsx', import.meta.url),
);
const statusNoticeSourcePath = fileURLToPath(
  new URL('../src/components/chat/AnalysisJobStatusNotice.tsx', import.meta.url),
);
const warningDetailsSourcePath = fileURLToPath(
  new URL('../src/components/chat/AnalysisWarningDetails.tsx', import.meta.url),
);
const stylesPath = fileURLToPath(
  new URL('../src/index.css', import.meta.url),
);
const logicSourcePath = fileURLToPath(
  new URL('../src/utils/analysisProgress.ts', import.meta.url),
);
const displayLogicSourcePath = fileURLToPath(
  new URL('../src/utils/analysisDisplay.ts', import.meta.url),
);
const confidenceLogicSourcePath = fileURLToPath(
  new URL('../src/utils/confidence.ts', import.meta.url),
);
const resultCardSourcePath = fileURLToPath(
  new URL('../src/components/chat/SecurityResultCard.tsx', import.meta.url),
);
const outcomeCardSourcePath = fileURLToPath(
  new URL('../src/components/analysis/AnalysisOutcomeCard.tsx', import.meta.url),
);
const detailsModalSourcePath = fileURLToPath(
  new URL('../src/components/chat/AnalysisDetailsModal.tsx', import.meta.url),
);
const reportsSourcePath = fileURLToPath(
  new URL('../src/pages/Reports.tsx', import.meta.url),
);
const archiveSummarySourcePath = fileURLToPath(
  new URL('../src/components/analysis/ArchiveInspectionSummary.tsx', import.meta.url),
);
const chatPageSourcePath = fileURLToPath(
  new URL('../src/pages/Chats.tsx', import.meta.url),
);
const chatSectionsSourcePath = fileURLToPath(
  new URL('../src/utils/chatSections.ts', import.meta.url),
);
const securityCenterSourcePath = fileURLToPath(
  new URL('../src/pages/SecurityCenter.tsx', import.meta.url),
);
const reportServiceSourcePath = fileURLToPath(
  new URL('../src/services/reportService.ts', import.meta.url),
);
const healthServiceSourcePath = fileURLToPath(
  new URL('../src/services/healthService.ts', import.meta.url),
);
const messageBubbleSourcePath = fileURLToPath(
  new URL('../src/components/chat/MessageBubble.tsx', import.meta.url),
);
const compiledPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.analysis-progress-test-target.mjs',
);
const compiledStatusNoticePath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.analysis-job-status-notice-test-target.mjs',
);
const compiledWarningDetailsPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.analysis-warning-details-test-target.mjs',
);
const compiledWarningIconPath = join(fileURLToPath(new URL('.', import.meta.url)), '.warning-icon-test-target.mjs');
const compiledDiagnosticsPath = join(fileURLToPath(new URL('.', import.meta.url)), '.diagnostics-test-target.mjs');
const compiledArchiveSummaryPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.archive-inspection-summary-test-target.mjs',
);
const compiledLogicPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.analysis-progress-logic-test-target.mjs',
);
const compiledChatSectionsPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.chat-sections-test-target.mjs',
);
const compiledDisplayLogicPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.analysis-display-logic-test-target.mjs',
);
const compiledConfidenceLogicPath = join(
  fileURLToPath(new URL('.', import.meta.url)),
  '.analysis-confidence-test-target.mjs',
);
const source = await readFile(sourcePath, 'utf8');
const statusNoticeSource = await readFile(statusNoticeSourcePath, 'utf8');
const warningDetailsSource = await readFile(warningDetailsSourcePath, 'utf8');
const warningIconSource = await readFile(new URL('../src/components/ui/WarningIcon.tsx', import.meta.url), 'utf8');
const diagnosticsSource = await readFile(new URL('../src/utils/diagnostics.ts', import.meta.url), 'utf8');
const resultModelSource = await readFile(new URL('../src/utils/analysisResult.ts', import.meta.url), 'utf8');
const earlyDisplaySource = await readFile(displayLogicSourcePath, 'utf8');
const earlyDisplayUrl = `data:text/javascript;base64,${Buffer.from(ts.transpileModule(earlyDisplaySource, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText).toString('base64')}`;
const { getResultState } = await import(`data:text/javascript;base64,${Buffer.from(ts.transpileModule(resultModelSource, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText.replace("from '@/utils/analysisDisplay'", `from '${earlyDisplayUrl}'`)).toString('base64')}`);
const stylesSource = await readFile(stylesPath, 'utf8');
const logicSource = await readFile(logicSourcePath, 'utf8');
const displayLogicSource = await readFile(displayLogicSourcePath, 'utf8');
const confidenceLogicSource = await readFile(confidenceLogicSourcePath, 'utf8');
const resultCardSource = await readFile(resultCardSourcePath, 'utf8');
const outcomeCardSource = await readFile(outcomeCardSourcePath, 'utf8');
const detailsModalSource = await readFile(detailsModalSourcePath, 'utf8');
const reportsSource = await readFile(reportsSourcePath, 'utf8');
const reportDetailsSource = await readFile(new URL('../src/components/reports/ReportDetails.tsx', import.meta.url), 'utf8');

// Follow the extracted Reports modules so assertions exercise their behavior
// rather than requiring all report logic to remain in the page component.
const reportModuleUrls = new Map();
async function reportModuleUrl(path) {
  if (reportModuleUrls.has(path)) return reportModuleUrls.get(path);
  const reportSource = await readFile(new URL(`../src/${path}.ts`, import.meta.url), 'utf8')
    .catch((error) => {
      if (error.code !== 'ENOENT') throw error;
      return readFile(new URL(`../src/${path}.tsx`, import.meta.url), 'utf8');
    });
  let code = ts.transpileModule(reportSource, {
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText.replace(/import ['"][^'"]+\.css['"];?/g, '').replace('import.meta.env.VITE_API_BASE_URL', "''");
  for (const match of code.matchAll(/from ['"]([^'"]+)['"]/g)) {
    const resolved = match[1].startsWith('@/')
      ? await reportModuleUrl(match[1].slice(2))
      : match[1].startsWith('.') ? await reportModuleUrl(posix.join(posix.dirname(path), match[1]))
        : import.meta.resolve(match[1]);
    code = code.replaceAll(match[0], `from '${resolved}'`);
  }
  const url = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
  reportModuleUrls.set(path, url);
  return url;
}
const { getReportPresentation } = await import(await reportModuleUrl('utils/reportPresentation'));
const { matchesSecurityReportFilter } = await import(await reportModuleUrl('utils/reportFilters'));
const { buildReportHtml } = await import(await reportModuleUrl('utils/reportExport'));
const { default: ReportDetails } = await import(await reportModuleUrl('components/reports/ReportDetails'));
const { default: AnalysisDetailsModal } = await import(await reportModuleUrl('components/chat/AnalysisDetailsModal'));
const savedReport = (extra = {}) => ({
  report_id: 19, report_number: 3, analysis_id: 7, sender_id: 5, sender_status: 'unknown_sender',
  analysis_date: '2026-10-24', analysis_time: '04:24:17', expires_at: '2026-11-23 04:24:17',
  content_analyzed: '', evidence: [], explanation: 'Saved report explanation.', analysis_status: 'completed',
  threat_category: 'Unknown', risk_level: 'Undetermined', ...extra,
});
const renderReportDetails = (report) => renderToStaticMarkup(React.createElement(ReportDetails, { report, onDelete: () => {} }));
const archiveSummarySource = await readFile(archiveSummarySourcePath, 'utf8');
const chatPageSource = await readFile(chatPageSourcePath, 'utf8');
const chatSectionsSource = await readFile(chatSectionsSourcePath, 'utf8');
const securityCenterSource = await readFile(securityCenterSourcePath, 'utf8');
const reportServiceSource = await readFile(reportServiceSourcePath, 'utf8');
const healthServiceSource = await readFile(healthServiceSourcePath, 'utf8');
const messageBubbleSource = await readFile(messageBubbleSourcePath, 'utf8');
const logicCompiled = ts.transpileModule(logicSource, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
await writeFile(compiledLogicPath, logicCompiled.outputText, 'utf8');
const chatSectionsCompiled = ts.transpileModule(chatSectionsSource, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
await writeFile(compiledChatSectionsPath, chatSectionsCompiled.outputText, 'utf8');
const displayLogicCompiled = ts.transpileModule(displayLogicSource, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
await writeFile(compiledDisplayLogicPath, displayLogicCompiled.outputText, 'utf8');
const confidenceLogicCompiled = ts.transpileModule(confidenceLogicSource, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
await writeFile(compiledConfidenceLogicPath, confidenceLogicCompiled.outputText, 'utf8');
const compiled = ts.transpileModule(source, {
  compilerOptions: {
    jsx: ts.JsxEmit.ReactJSX,
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
const statusNoticeCompiled = ts.transpileModule(statusNoticeSource, {
  compilerOptions: {
    jsx: ts.JsxEmit.ReactJSX,
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
const warningDetailsCompiled = ts.transpileModule(warningDetailsSource, {
  compilerOptions: {
    jsx: ts.JsxEmit.ReactJSX,
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
function withSharedWarningImports(output) {
  return output.replace("from '@/components/ui/WarningIcon'", `from '${pathToFileURL(compiledWarningIconPath).href}'`)
    .replace("from '@/utils/diagnostics'", `from '${pathToFileURL(compiledDiagnosticsPath).href}'`);
}
const componentOutput = withSharedWarningImports(compiled.outputText).replace(
  "from '@/utils/analysisProgress'",
  `from '${pathToFileURL(compiledLogicPath).href}'`,
).replace(
  "from '@/utils/analysisDisplay'",
  `from '${pathToFileURL(compiledDisplayLogicPath).href}'`,
).replace(
  "from '@/components/chat/AnalysisWarningDetails'",
  `from '${pathToFileURL(compiledWarningDetailsPath).href}'`,
);
const statusNoticeOutput = withSharedWarningImports(statusNoticeCompiled.outputText).replace(
  "from '@/components/chat/AnalysisWarningDetails'",
  `from '${pathToFileURL(compiledWarningDetailsPath).href}'`,
);
await writeFile(compiledPath, componentOutput, 'utf8');
await writeFile(compiledStatusNoticePath, statusNoticeOutput, 'utf8');
await writeFile(compiledWarningDetailsPath, withSharedWarningImports(warningDetailsCompiled.outputText), 'utf8');
await writeFile(compiledWarningIconPath, ts.transpileModule(warningIconSource, {
  compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText, 'utf8');
await writeFile(compiledDiagnosticsPath, ts.transpileModule(diagnosticsSource, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText, 'utf8');
const archiveSummaryCompiled = ts.transpileModule(archiveSummarySource, {
  compilerOptions: {
    jsx: ts.JsxEmit.ReactJSX,
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
});
await writeFile(compiledArchiveSummaryPath, archiveSummaryCompiled.outputText, 'utf8');
const { default: AnalysisProgress } = await import(
  `${pathToFileURL(compiledPath).href}?test=${Date.now()}`
);
const { default: AnalysisJobStatusNotice } = await import(
  `${pathToFileURL(compiledStatusNoticePath).href}?notice=${Date.now()}`
);
const { default: AnalysisWarningDetails } = await import(
  `${pathToFileURL(compiledWarningDetailsPath).href}?warning=${Date.now()}`
);
const { default: ArchiveInspectionSummary } = await import(
  `${pathToFileURL(compiledArchiveSummaryPath).href}?archive=${Date.now()}`
);
const {
  calculateAnalysisProgress,
  shouldPollAnalysisJobs,
} = await import(`${pathToFileURL(compiledLogicPath).href}?logic=${Date.now()}`);
const {
  getAnalysisLimitationMessage,
  formatAnalysisStatus,
  getArchiveInspectionStats,
  isArchiveInspectionIncomplete,
  formatStaticIndicatorList,
  normalizeAttachmentExplanation,
  normalizeAnalysisFailureMessage,
  omitArchiveSummaryForDisplay,
} = await import(`${pathToFileURL(compiledDisplayLogicPath).href}?display=${Date.now()}`);
const { normalizeConfidenceAssessment } = await import(
  `${pathToFileURL(compiledConfidenceLogicPath).href}?confidence=${Date.now()}`
);
const { selectUnknownSenderChats } = await import(
  `${pathToFileURL(compiledChatSectionsPath).href}?chat-sections=${Date.now()}`
);
const { redactDiagnosticText, redactDiagnosticValue } = await import(pathToFileURL(compiledDiagnosticsPath).href);
await unlink(compiledPath);
await unlink(compiledChatSectionsPath);
await unlink(compiledStatusNoticePath);
await unlink(compiledWarningDetailsPath);
await unlink(compiledWarningIconPath);
await unlink(compiledDiagnosticsPath);
await unlink(compiledArchiveSummaryPath);
await unlink(compiledLogicPath);
await unlink(compiledDisplayLogicPath);
await unlink(compiledConfidenceLogicPath);

test('Unknown section displays one conversation per unknown sender identity', () => {
  const chats = [
    { chat_id: 4, participant_id: 42, classification: 'unknown_sender' },
    { chat_id: 3, participant_id: 42, classification: 'unknown_sender' },
    { chat_id: 2, participant_id: 51, classification: 'unknown_sender' },
    { chat_id: 1, participant_id: 71, classification: 'saved_contact' },
  ];

  assert.deepEqual(
    selectUnknownSenderChats(chats).map((chat) => chat.chat_id),
    [4, 2],
  );
  assert.match(chatPageSource, /selectUnknownSenderChats\(chats\)/);
  assert.match(securityCenterSource, /getSecurityCenterSummary/);
  assert.match(securityCenterSource, /summary\?\.unknown_senders/);
  assert.match(securityCenterSource, /value: summary\?\.threat_messages/);
  assert.doesNotMatch(securityCenterSource, /reports\.filter\([\s\S]{0,200}sender_status/);
});

test('Security Center deduplicates its summary request and separates analysis status from result summary', () => {
  assert.match(reportServiceSource, /securityCenterSummaryRequest/);
  assert.match(reportServiceSource, /securityCenterSummaryRequest\?\.token === token/);
  assert.match(reportServiceSource, /return securityCenterSummaryRequest\.promise/);
  assert.match(reportServiceSource, /invalidateSecurityCenterSummaryRequest\(\)/);
  assert.equal((reportServiceSource.match(/invalidateSecurityCenterSummaryRequest\(\);/g) ?? []).length, 2);
  assert.match(healthServiceSource, /if \(healthRequest\) return withRequestSignal\(healthRequest, options\.signal\)/);
  assert.match(reportServiceSource, /timeoutMs: 8_000/);
  assert.match(securityCenterSource, /activity\.summary/);
  assert.match(securityCenterSource, /activity\.status/);
  assert.match(securityCenterSource, /Retry/);
  assert.match(securityCenterSource, /className="sc-stats"/);
});

test('static analysis structured findings keep type, source, evidence, and explanation in display text', () => {
  const findings = formatStaticIndicatorList([
    {
      indicator_type: 'encoded_command_with_interpreter',
      matched_evidence: 'The report describes an encoded command with an interpreter.',
      source: 'extracted_document_text',
      explanation: 'The command was not executed.',
    },
    'Legacy string indicator',
  ]);

  assert.equal(findings.length, 2);
  assert.match(findings[0], /encoded command with interpreter/);
  assert.match(findings[0], /Source: extracted document text/);
  assert.match(findings[0], /Evidence: The report describes an encoded command/);
  assert.match(findings[0], /The command was not executed/);
  assert.equal(findings[1], 'Legacy string indicator');
});

test('analysis completion labels stay consistent for chat, details, reports, and printable export', () => {
  assert.equal(formatAnalysisStatus('completed'), 'Complete');
  assert.equal(formatAnalysisStatus('completed_with_warnings'), 'Complete with warnings');
  assert.equal(formatAnalysisStatus('partial'), 'Partially Analyzed');
  assert.equal(formatAnalysisStatus('unsupported'), 'Unsupported');
  assert.equal(formatAnalysisStatus('timeout'), 'Failed');
  assert.equal(formatAnalysisStatus('failed'), 'Failed');
  assert.equal(formatAnalysisStatus('running'), 'Running');

  assert.match(resultCardSource, /formatAnalysisStatus\(state\.status, 'Status unavailable'\)/);
  assert.match(detailsModalSource, /processingStatus=\{statusForDisplay\}/);
  assert.match(outcomeCardSource, /formatAnalysisStatus\(processingStatus, 'Status unavailable'\)/);
  assert.match(reportsSource, /formatAnalysisStatus\(view\.status\)/);
  assert.match(reportDetailsSource, /formatAnalysisStatus\(view\.status\)/);
  for (const analysis_status of ['completed', 'completed_with_warnings', 'partial', 'unsupported', 'failed']) {
    const report = savedReport({ analysis_status });
    assert.ok(renderReportDetails(report).includes(formatAnalysisStatus(analysis_status)));
    assert.ok(buildReportHtml(report).includes(`<div class="label">Processing status</div><div class="value">${formatAnalysisStatus(analysis_status)}</div>`));
  }
});

test('legacy confidence values display zero available support without retaining old checklist percentages', () => {
  const legacy = normalizeConfidenceAssessment({
    score: 50,
    display: '50%',
    status: 'scored',
    method: 'deterministic_evidence_support_rubric_v1',
    explanation: 'Old checklist score.',
    criteria: {
      direct_deterministic_support: true,
      independent_cross_source_corroboration: false,
      direct_finding_count: 1,
      independent_source_count: 1,
      cross_source_match_count: 0,
    },
    interpretation: 'Old index.',
  }, 'Threat Detected');

  assert.equal(legacy.score, 0);
  assert.equal(legacy.display, '0%');
  assert.match(legacy.explanation, /prior or invalid confidence value/i);
  assert.match(legacy.explanation, /not a finding that the content is safe/);
  assert.equal(legacy.criteria.direct_deterministic_support, true);

  const current = normalizeConfidenceAssessment({
    score: null,
    display: 'Insufficient evidence',
    status: 'insufficient_evidence',
    method: 'confidence_not_calibrated_v2',
    explanation: '1 direct finding supports the threat result, but no calibration exists.',
    criteria: {
      direct_deterministic_support: true,
      independent_cross_source_corroboration: false,
      direct_finding_count: 1,
      independent_source_count: 1,
      cross_source_match_count: 0,
    },
    interpretation: 'No confidence score.',
  }, 'Threat Detected');
  assert.equal(current.score, 0);
  assert.equal(current.display, '0%');
  assert.match(current.explanation, /historical score not recorded/);
});

test('current confidence scores retain backend evidence, explanation, and provisional interpretation', async () => {
  const value = {
    score: 67,
    display: 'stale display',
    status: 'scored',
    method: 'evidence_weighted_classification_v3',
    explanation: 'Deterministic findings support this classification, with incomplete model coverage.',
    evidence_count: 3,
    evidence_quality: 'Moderate',
    analysis_completion_status: 'partial',
    components: { applied_ceiling: 70 },
    criteria: { direct_deterministic_support: true, independent_cross_source_corroboration: false,
      direct_finding_count: 3, independent_source_count: 1, cross_source_match_count: 0 },
  };
  const confidence = normalizeConfidenceAssessment(value, 'Threat Detected');
  assert.equal(confidence.score, 67);
  assert.equal(confidence.display, '67%');
  assert.equal(confidence.explanation, value.explanation);
  assert.equal(confidence.evidence_count, 3);
  assert.equal(confidence.evidence_quality, 'Moderate');
  assert.equal(confidence.analysis_completion_status, 'partial');
  assert.deepEqual(confidence.components, value.components);
  assert.equal(confidence.calibration_status, 'provisional_methodology_based');
  assert.match(confidence.interpretation, /not a statistically calibrated probability/);
  const { default: ConfidenceSummary } = await import(await reportModuleUrl('components/analysis/ConfidenceAssessmentSummary'));
  const html = renderToStaticMarkup(React.createElement(ConfidenceSummary, { assessment: confidence }));
  assert.match(html, /Confidence score: 67%/);
  assert.match(html, /Moderate classification confidence/);
  assert.match(html, /Evidence count: 3/);
  assert.match(html, /Evidence quality: Moderate/);
  assert.match(html, /Analysis completion: partial/);
  assert.match(html, /stroke-dashoffset="33"/);
});

test('confidence rejects malformed numerical support and accepts score aliases without changing outcomes', () => {
  const method = 'evidence_weighted_classification_v3';
  for (const score of [NaN, Infinity, -1, 101, '82', true, null, undefined]) {
    const confidence = normalizeConfidenceAssessment({ score, method });
    assert.equal(confidence.score, 0);
    assert.equal(confidence.display, '0%');
  }
  for (const score of [0, 100]) {
    const confidence = normalizeConfidenceAssessment(null, null, {
      confidence_score: score, confidence_method: method, confidence_explanation: 'Saved estimate.',
      confidence_components: { applied_ceiling: 100 },
    });
    assert.equal(confidence.score, score);
    assert.equal(confidence.explanation, 'Saved estimate.');
    assert.equal(confidence.criteria.independent_cross_source_corroboration, false);
    assert.equal(confidence.components.applied_ceiling, 100);
  }
  const analysis = { processing_status: 'partial', confidence_score: 100,
    threat_assessment: { outcome: 'Unable to Determine', risk_level: 'Undetermined' } };
  assert.equal(getResultState(analysis).safe, false);
  assert.equal(getResultState(analysis).headline, 'Unable to Determine');
});

const snapshot = (overrides = {}) => ({
  request_id: 'test-request',
  chat_id: 7,
  status: 'completed',
  phase: 'completed',
  message: 'Messages and completed security checks are ready.',
  jobs: [],
  ...overrides,
});

const render = (progress, props = {}) => renderToStaticMarkup(
  React.createElement(AnalysisProgress, { progress, ...props }),
);
const renderStatusNotice = (job, onRetry = () => Promise.resolve()) => renderToStaticMarkup(
  React.createElement(AnalysisJobStatusNotice, { job, onRetry }),
);
const renderWarningDetails = (props) => renderToStaticMarkup(
  React.createElement(AnalysisWarningDetails, props),
);

test('warning disclosure provides a labeled keyboard-operable trigger and hidden detail panel', () => {
  const markup = renderWarningDetails({
    label: 'Stage 2: File inspection',
    detail: 'Partial inspection: Text extraction retained 1,498 characters; omitted content was not inspected.',
  });

  assert.match(markup, /<button[^>]+aria-label="Warning details for Stage 2: File inspection"/);
  assert.match(markup, /aria-expanded="false"/);
  assert.match(markup, /title="Warning details for Stage 2: File inspection"/);
  assert.equal((markup.match(/<svg\b/g) ?? []).length, 1);
  assert.match(markup, /lucide-circle-alert/);
  assert.doesNotMatch(markup, />!<\/span>/);
  assert.doesNotMatch(markup, /Text extraction retained 1,498 characters/);
  assert.match(warningDetailsSource, /type="button"[\s\S]*?onClick=\{\(\) => setOpen\(\(previous\) => !previous\)\}/);
  assert.match(warningDetailsSource, /event\.key !== 'Escape'/);
  assert.match(warningDetailsSource, /addEventListener\('pointerdown', dismissOutside, true\)/);
  assert.match(warningDetailsSource, /aria-label=\{`Close/);
  assert.match(warningDetailsSource, /redactDiagnosticText\(detail\)/);
});

test('technical diagnostics redact nested credentials without hiding check results', () => {
  const diagnostic = {
    processing_status: 'partial',
    credential_request_detected: true,
    credential_request_types: ['password'],
    nested: [{ api_key: 'private-key-value', OPENAI_API_KEY: 'provider-secret', AWS_SECRET_ACCESS_KEY: 'aws-secret', refresh_token: 'refresh-value' }],
    message: 'Request failed: Authorization: Bearer bearer-secret',
  };
  const safe = redactDiagnosticValue(diagnostic);
  const serialized = JSON.stringify(safe);
  for (const secret of ['private-key-value', 'provider-secret', 'aws-secret', 'refresh-value', 'bearer-secret']) {
    assert.doesNotMatch(serialized, new RegExp(secret));
  }
  assert.equal(safe.processing_status, 'partial');
  assert.equal(safe.credential_request_detected, true);
  assert.deepEqual(safe.credential_request_types, ['password']);
  assert.equal(diagnostic.nested[0].api_key, 'private-key-value');
});

test('diagnostic text redacts headers, URL credentials, assignments, model keys and private keys', () => {
  const diagnostic = [
    'https://local-user:local-pass@model.example/api?access_token=query-secret',
    'password="password with spaces"; OPENAI_API_KEY=provider-secret',
    '{"cookie":"session=private-cookie", "authorization":"Bearer private-auth"}',
    'Cookie: session=header-cookie; csrftoken=header-csrf',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturesample',
    'sk-proj-12345678901234567890',
    '-----BEGIN PRIVATE KEY-----\nprivate-key-body\n-----END PRIVATE KEY-----',
  ].join('\n');
  const safe = redactDiagnosticText(diagnostic);
  for (const secret of ['local-user', 'local-pass', 'query-secret', 'password with spaces', 'provider-secret', 'private-cookie', 'private-auth', 'header-cookie', 'header-csrf', 'signaturesample', '12345678901234567890', 'private-key-body']) {
    assert.doesNotMatch(safe, new RegExp(secret));
  }
  assert.match(safe, /model\.example\/api/);
  assert.equal(redactDiagnosticText(safe), safe);
  assert.equal(redactDiagnosticText('File extraction failed; 3 of 8 checks completed.'), 'File extraction failed; 3 of 8 checks completed.');
});

test('warning disclosure replaces duplicate parent warning icons and keeps distinct details', () => {
  assert.match(source, /!warningDetail &&/);
  assert.match(statusNoticeSource, /!job\.error\?\.trim\(\)/);
  assert.match(messageBubbleSource, /!\(isUnknownSender && !isOwn\) && <WarningIcon/);
  assert.match(resultCardSource, /onClick=\{\(\) => setDetail\('warning'\)\}/);
  const report = savedReport({ processing_warnings: ['Skipped embedded object.', ' skipped EMBEDDED object. '], analysis_limitations: ['A distinct text extraction limitation.'] });
  assert.deepEqual(getReportPresentation(report).warnings, ['Skipped embedded object.', 'A distinct text extraction limitation.']);
  const markup = renderReportDetails(report);
  assert.equal((markup.match(/aria-label="Analysis limitations"/g) ?? []).length, 1);
  const warningPanel = markup.match(/<section class="report-detail-warning"[\s\S]*?<\/section>/)?.[0] ?? '';
  assert.match(warningPanel, /Skipped embedded object\./);
  assert.match(warningPanel, /A distinct text extraction limitation\./);
  assert.equal((warningPanel.match(/Skipped embedded object\./g) ?? []).length, 1);
  assert.match(detailsModalSource, /warnings=\{additionalWarnings\}/);
  assert.match(outcomeCardSource, /const uniqueWarnings = warnings/);
  assert.doesNotMatch(resultCardSource, />!<|>⚠</);
  assert.match(resultCardSource, /redactDiagnosticText/);
  assert.match(detailsModalSource, /candidate\.toLocaleLowerCase\(\) === warning\.toLocaleLowerCase\(\)/);
});

test('idle and terminal snapshots do not render an active progress indicator', () => {
  assert.equal(render(snapshot()), '');
  assert.equal(render(snapshot({
    status: 'cancelled',
    phase: 'cancelled',
    jobs: [{
      job_id: 'cancelled',
      message_id: 901,
      message_number: 1,
      status: 'cancelled',
      current_stage_id: null,
      current_stage: null,
      stages: [],
      completed_stages: 1,
      total_stages: 4,
      progress_percent: 25,
      error: 'Analysis was cancelled.',
    }],
  })), '');
  assert.equal(render(snapshot({
    status: 'failed',
    phase: 'failed',
    jobs: [{
      job_id: 'failed',
      message_id: 902,
      message_number: 2,
      status: 'failed',
      current_stage_id: null,
      current_stage: null,
      stages: [],
      completed_stages: 2,
      total_stages: 4,
      progress_percent: 50,
      error: 'Analysis incomplete.',
    }],
  })), '');
  assert.equal(render(snapshot({
    jobs: [{
      job_id: 'partial',
      message_id: 903,
      message_number: 3,
      status: 'partial',
      current_stage_id: null,
      current_stage: null,
      stages: [
        { id: 'file_inspection', label: 'File inspection', status: 'warning' },
        { id: 'report_persistence', label: 'Saving report', status: 'completed' },
      ],
      completed_stages: 1,
      total_stages: 2,
      progress_percent: 50,
      error: 'One or more files were encrypted.',
    }],
  })), '');
  assert.equal(render(snapshot({
    jobs: [{
      job_id: 'finished',
      message_id: 900,
      message_number: 3,
      status: 'completed',
      current_stage_id: null,
      current_stage: null,
      stages: [],
      completed_stages: 4,
      total_stages: 4,
      progress_percent: 100,
      error: null,
    }],
  })), '');
});

test('no progress is shown until a genuine queued or running job exists', () => {
  const markup = render(snapshot({
    status: 'running',
    phase: 'analyzing',
    waiting_message_id: 900,
    waiting_message_number: 1,
    message: 'Waiting for the active analysis of this message.',
  }));

  assert.equal(markup, '');
});

test('running jobs show their actual progress and per-chat message number', () => {
  const markup = render(snapshot({
    status: 'running',
    phase: 'analyzing',
    jobs: [{
      job_id: 'active',
      message_id: 900,
      message_number: 2,
      status: 'running',
      current_stage_id: 'evidence_extraction',
      current_stage: 'Checking static indicators',
      stages: [
        { id: 'url_detection', label: 'URL checks', status: 'completed' },
        { id: 'file_inspection', label: 'File inspection', status: 'skipped' },
        { id: 'evidence_extraction', label: 'Evidence extraction', status: 'running' },
        { id: 'cross_verification', label: 'Cross-checking', status: 'pending' },
        { id: 'local_llm_analysis', label: 'Local model', status: 'pending' },
        { id: 'consistency_validation', label: 'Validation', status: 'pending' },
        { id: 'report_persistence', label: 'Saving report', status: 'pending' },
      ],
      completed_stages: 0,
      total_stages: 0,
      progress_percent: 92,
      error: null,
    }],
  }));

  assert.match(markup, /width:14%/);
  assert.match(markup, /14%/);
  assert.match(markup, /Message #2/);
  assert.doesNotMatch(markup, /Message #900/);
});

test('stage percentage remains accurate while the opaque local model is running', () => {
  const job = {
    job_id: 'changing-progress',
    message_id: 912,
    message_number: 13,
    status: 'running',
    current_stage_id: 'local_llm_analysis',
    current_stage: 'Running local LLM analysis (qwen3:4b)',
    stages: [
      { id: 'url_detection', label: 'URL checks', status: 'completed' },
      { id: 'file_inspection', label: 'File inspection', status: 'completed' },
      { id: 'evidence_extraction', label: 'Evidence', status: 'running' },
      { id: 'cross_verification', label: 'Cross-check', status: 'pending' },
      { id: 'local_llm_analysis', label: 'Local model (qwen3:4b)', status: 'pending' },
      { id: 'consistency_validation', label: 'Validation', status: 'pending' },
      { id: 'report_persistence', label: 'Save report', status: 'pending' },
    ],
    completed_stages: 2,
    total_stages: 7,
    progress_percent: 29,
    error: null,
  };
  const firstMarkup = render(snapshot({ status: 'running', phase: 'analyzing' }), { job });
  const updatedJob = {
    ...job,
    stages: job.stages.map((stage, index) => ({
      ...stage,
      status: index < 4 ? 'completed' : index === 4 ? 'running' : 'pending',
    })),
    completed_stages: 4,
    progress_percent: 57,
  };
  const updatedMarkup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: updatedJob,
  });

  assert.match(firstMarkup, /width:29%/);
  assert.match(updatedMarkup, /width:57%/);
  assert.match(updatedMarkup, /aria-valuenow="57"/);
  assert.match(updatedMarkup, />57%</);
  assert.match(updatedMarkup, /4 of 7 stages completed; local model progress is not reported/);
  assert.match(updatedMarkup, /Running local LLM analysis \(qwen3:4b\)/);
  assert.match(updatedMarkup, /analysis-progress-fill-active/);
  assert.equal(updatedJob.job_id, job.job_id);
});

test('seven-stage progress uses backend stage data for the percentage and checklist', () => {
  const stages = [
    { id: 'url_detection', label: 'Checking message URLs', status: 'completed' },
    { id: 'file_inspection', label: 'File inspection', status: 'warning' },
    { id: 'evidence_extraction', label: 'Extracting evidence', status: 'completed' },
    { id: 'cross_verification', label: 'Cross-checking', status: 'completed' },
    { id: 'local_llm_analysis', label: 'Local AI analysis (qwen3:4b)', status: 'completed' },
    { id: 'consistency_validation', label: 'Validation', status: 'completed' },
    { id: 'report_persistence', label: 'Saving report', status: 'pending' },
  ];
  const metrics = calculateAnalysisProgress(stages, 'running');
  const markup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: {
      job_id: 'active-seven-stage',
      message_id: 900,
      message_number: 7,
      status: 'running',
      current_stage_id: 'report_persistence',
      current_stage: 'Saving report',
      stages,
      completed_stages: 99,
      total_stages: 99,
      progress_percent: 99,
      error: null,
    },
  });

  assert.deepEqual(metrics, { reliable: true, completed: 5, total: 7, percent: 71 });
  assert.match(markup, /width:71%/);
  assert.match(markup, /aria-valuenow="71"/);
  assert.match(markup, /AI Security Analysis/);
  assert.match(markup, /Analyzing/);
  assert.match(markup, /5 of 7 stages completed/);
  assert.match(markup, /Saving security report/);
  assert.match(markup, /Identifying file type and extracting text safely/);
  assert.match(markup, /Running local LLM analysis \(qwen3:4b\)/);
  assert.match(markup, /Warning/);
  assert.match(markup, /Completed/);
  assert.doesNotMatch(markup, /width:99%/);
});

test('archive member enumeration and completed inspection stay visible in the file stage', () => {
  const archiveDetail = 'ZIP depth 2: processed 4 of 23 file members; 3 fully inspected.';
  const stages = [
    { id: 'url_detection', label: 'Checking message URLs', status: 'completed' },
    { id: 'file_inspection', label: archiveDetail, status: 'running' },
    { id: 'evidence_extraction', label: 'Extracting evidence', status: 'pending' },
    { id: 'cross_verification', label: 'Cross-checking evidence', status: 'pending' },
    { id: 'local_llm_analysis', label: 'Running local AI analysis', status: 'pending' },
    { id: 'consistency_validation', label: 'Validating analysis', status: 'pending' },
    { id: 'report_persistence', label: 'Saving report', status: 'pending' },
  ];
  const markup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: {
      job_id: 'archive-member-progress',
      message_id: 919,
      message_number: 23,
      status: 'running',
      current_stage_id: 'file_inspection',
      current_stage: archiveDetail,
      stages,
      error: null,
    },
  });

  assert.match(markup, /ZIP depth 2: processed 4 of 23 file members; 3 fully inspected\./);
  assert.match(markup, /Identifying file type and extracting text safely/);
  assert.match(markup, /aria-valuenow="14"/);
});

test('warning, failed, skipped, pending, and running stages never count as complete', () => {
  const stages = [
    { id: 'done', label: 'Done', status: 'completed' },
    { id: 'warning', label: 'Warning stage', status: 'warning' },
    { id: 'failed', label: 'Failed stage', status: 'failed' },
    { id: 'skipped', label: 'Skipped stage', status: 'skipped' },
    { id: 'pending', label: 'Pending stage', status: 'pending' },
    { id: 'running', label: 'Running stage', status: 'running' },
  ];
  const metrics = calculateAnalysisProgress(stages, 'running');

  assert.deepEqual(metrics, { reliable: true, completed: 1, total: 6, percent: 17 });
});

test('a completed job reaches 100 only when every required stage completed and skipped work was non-applicable', () => {
  const stages = [
    { id: 'url_detection', label: 'URLs', status: 'completed' },
    { id: 'file_inspection', label: 'File inspection', status: 'skipped' },
    { id: 'evidence_extraction', label: 'Evidence', status: 'completed' },
    { id: 'cross_verification', label: 'Cross-check', status: 'completed' },
    { id: 'local_llm_analysis', label: 'Local model', status: 'completed' },
    { id: 'consistency_validation', label: 'Validation', status: 'completed' },
    { id: 'report_persistence', label: 'Save report', status: 'completed' },
  ];

  assert.deepEqual(calculateAnalysisProgress(stages, 'running'), {
    reliable: true, completed: 6, total: 7, percent: 86,
  });
  assert.deepEqual(calculateAnalysisProgress(stages, 'completed'), {
    reliable: true, completed: 6, total: 7, percent: 100,
  });
  assert.equal(calculateAnalysisProgress(
    stages.map((stage) => stage.id === 'report_persistence' ? { ...stage, status: 'failed' } : stage),
    'completed',
  ).percent, 71);
});

test('stage checklist shows each reported status without treating warnings as completed', () => {
  const markup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: {
      job_id: 'stage-statuses',
      message_id: 911,
      message_number: 12,
      status: 'running',
      current_stage_id: 'cross_verification',
      current_stage: 'Cross-checking evidence',
      stages: [
        { id: 'url_detection', label: 'Checking URLs', status: 'completed' },
        {
          id: 'file_inspection', label: 'Partial inspection', status: 'warning',
          detail: 'Partial inspection: embedded object payloads were inventoried but not fully inspected because the content decoder is unavailable for this PowerPoint record type. Full explanation stays available in the warning details popover.',
        },
        { id: 'evidence_extraction', label: 'Evidence extraction', status: 'running' },
        { id: 'cross_verification', label: 'Cross-checking', status: 'waiting' },
        { id: 'local_llm_analysis', label: 'Waiting for model capacity (qwen3:4b)', status: 'failed' },
        { id: 'consistency_validation', label: 'Validation', status: 'skipped' },
        { id: 'report_persistence', label: 'Saving report', status: 'pending' },
      ],
      completed_stages: 99,
      total_stages: 99,
      progress_percent: 99,
      error: null,
    },
  });

  assert.match(markup, /Checking message URLs/);
  assert.match(markup, /Extracting security evidence/);
  assert.match(markup, /Cross-checking evidence/);
  assert.match(markup, /Warning/);
  assert.match(markup, /Warning details for Stage 2: Identifying file type and extracting text safely/);
  assert.doesNotMatch(markup, /Full explanation stays available in the warning details popover/);
  assert.doesNotMatch(markup, /-webkit-line-clamp:2/);
  assert.match(markup, /Failed/);
  assert.match(markup, /Skipped/);
  assert.match(markup, /Pending/);
  assert.match(markup, /waiting for Cross-checking evidence/);
  assert.match(markup, /aria-valuenow="14"/);
  assert.match(markup, /width:14%/);
  assert.doesNotMatch(markup, /Attachment inspection is limited|archive accounting|evidence text/i);
  assert.doesNotMatch(markup, /width:99%|99% ·/);
});

test('model capacity wait keeps completed-stage percentage truthful while showing active state', () => {
  const stages = [
    { id: 'url_detection', label: 'Checking message URLs', status: 'completed' },
    { id: 'file_inspection', label: 'Identifying file type', status: 'skipped' },
    { id: 'evidence_extraction', label: 'Extracting security evidence', status: 'completed' },
    { id: 'cross_verification', label: 'Cross-checking evidence', status: 'completed' },
    { id: 'local_llm_analysis', label: 'Waiting for local model capacity (qwen3:4b)', status: 'waiting' },
    { id: 'consistency_validation', label: 'Validating the analysis', status: 'pending' },
    { id: 'report_persistence', label: 'Saving security report', status: 'pending' },
  ];
  const expectedPercent = calculateAnalysisProgress(stages, 'running').percent;
  const markup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: {
      job_id: 'waiting-for-model',
      message_id: 913,
      message_number: 14,
      status: 'running',
      current_stage_id: 'local_llm_analysis',
      current_stage: 'Waiting for local model capacity (qwen3:4b)',
      stages,
      completed_stages: 1,
      total_stages: 2,
      progress_percent: 50,
      error: null,
    },
  });

  assert.match(markup, />Waiting</);
  assert.match(markup, /Waiting for local model capacity \(qwen3:4b\)/);
  assert.match(markup, /3 of 7 stages completed; waiting for local model capacity/);
  assert.match(markup, /Running local LLM analysis \(qwen3:4b\)/);
  assert.match(markup, /aria-label="Stage 5, Running local LLM analysis \(qwen3:4b\): Waiting"/);
  assert.match(markup, new RegExp(`aria-valuenow="${expectedPercent}"`));
  assert.match(markup, new RegExp(`width:${expectedPercent}%`));
  assert.match(markup, new RegExp(`>${expectedPercent}%`));
  assert.match(markup, /animate-spin text-sky-200 motion-reduce:animate-none/);
  assert.match(markup, /analysis-progress-fill-active/);
  assert.match(markup, /analysis-progress-activity/);
  assert.doesNotMatch(markup, new RegExp(`${(expectedPercent ?? 0) + 1}%`));
});

test('running job without trustworthy stages does not invent progress', () => {
  const markup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: {
      job_id: 'indeterminate',
      message_id: 904,
      message_number: 8,
      status: 'running',
      current_stage_id: null,
      current_stage: 'Processing attachment',
      stages: [],
      completed_stages: 4,
      total_stages: 5,
      progress_percent: 80,
      error: null,
    },
  });

  assert.doesNotMatch(markup, /animate-progress-indeterminate/);
  assert.match(markup, /Stage progress unavailable/);
  assert.doesNotMatch(markup, /aria-valuenow/);
  assert.doesNotMatch(markup, /80%/);
  assert.match(markup, /analysis-progress-activity/);
  assert.equal((markup.match(/animate-spin/g) ?? []).length, 1);
});

test('active progress has no timer-driven or random percentage and respects reduced motion', () => {
  assert.doesNotMatch(source, /Math\.random|setInterval|threshold/);
  assert.match(source, /animate-spin text-cyan-200[^\n]*motion-reduce:animate-none/);
  assert.match(source, /transition-\[width\] duration-500 ease-out motion-reduce:transition-none/);
  assert.match(source, /analysis-progress-fill-active/);
  assert.match(source, /analysis-progress-activity/);
  assert.match(stylesSource, /@keyframes analysisProgressShimmer/);
  assert.match(stylesSource, /@keyframes analysisProgressActivity/);
  assert.match(stylesSource, /\.analysis-dashboard::before/);
  assert.match(stylesSource, /repeating-radial-gradient/);
  assert.match(stylesSource, /prefers-reduced-motion: reduce/);
  assert.match(stylesSource, /\.analysis-progress-fill-active::after\s*\{\s*animation: none;/);
  assert.match(stylesSource, /\.analysis-progress-activity\s*\{\s*animation: none;/);
});

test('neon progress dashboard uses a responsive layout and truthful local-model progress', () => {
  const stages = [
    { id: 'url_detection', label: 'Checking URLs', status: 'completed' },
    { id: 'file_inspection', label: 'File inspection', status: 'skipped' },
    { id: 'evidence_extraction', label: 'Extracting evidence', status: 'completed' },
    { id: 'cross_verification', label: 'Cross-checking', status: 'completed' },
    { id: 'local_llm_analysis', label: 'Local model analysis (qwen3:4b)', status: 'running' },
    { id: 'consistency_validation', label: 'Validation', status: 'pending' },
    { id: 'report_persistence', label: 'Saving report', status: 'pending' },
  ];
  const expectedPercent = calculateAnalysisProgress(stages, 'running').percent;
  const markup = render(snapshot({ status: 'running', phase: 'analyzing' }), {
    job: {
      job_id: 'compact-progress',
      message_id: 906,
      message_number: 10,
      status: 'running',
      current_stage_id: 'local_llm_analysis',
      current_stage: 'Local model analysis',
      stages,
      completed_stages: 0,
      total_stages: 7,
      progress_percent: 0,
      error: null,
    },
  });

  assert.match(markup, /analysis-dashboard/);
  assert.match(markup, /box-border/);
  assert.match(messageBubbleSource, /className="analysis-result-container my-2 box-border w-full min-w-0 max-w-\[624px\] self-start"/);
  assert.match(source, /w-full max-w-\[780px\]/);
  assert.match(markup, /analysis-stage-grid/);
  assert.match(stylesSource, /grid-template-columns: repeat\(auto-fit, minmax\(min\(100%, 13rem\), 1fr\)\)/);
  assert.match(markup, /Local LLM/);
  assert.match(markup, /qwen3:4b/);
  assert.match(markup, /Message #10/);
  assert.match(markup, /h-2\.5 overflow-hidden rounded-full/);
  assert.match(markup, /analysis-progress-fill-active/);
  assert.match(markup, /analysis-progress-activity/);
  assert.match(markup, new RegExp(`aria-valuenow="${expectedPercent}"`));
  assert.match(markup, new RegExp(`style="width:${expectedPercent}%`));
  assert.match(markup, new RegExp(`>${expectedPercent}%`));
  assert.match(markup, /transition-\[border-color,background-color,box-shadow,transform\] duration-200/);
  assert.match(source, /case 'waiting':\s+return <Loader2[^\n]+animate-spin text-sky-200 motion-reduce:animate-none/);
  assert.equal((markup.match(/animate-spin/g) ?? []).length, 1);
  assert.match(markup, /aria-label="Stage 5, Running local LLM analysis \(qwen3:4b\): Running"/);
  assert.match(markup, /3 of 7 stages completed; local model progress is not reported/);
  assert.match(markup, new RegExp(`aria-valuenow="${expectedPercent}"|width:${expectedPercent}%|>${expectedPercent}%`));
  assert.match(markup, /\[overflow-wrap:anywhere\]/);
});

test('terminal jobs never render a progress component, even if an old stage snapshot says running', () => {
  const markup = render(snapshot({ status: 'failed', phase: 'failed' }), {
    job: {
      job_id: 'terminal-stale-stage',
      message_id: 905,
      message_number: 9,
      status: 'failed',
      current_stage_id: 'local_llm_analysis',
      current_stage: 'Local model analysis',
      stages: [{ id: 'local_llm_analysis', label: 'Local model analysis', status: 'running' }],
      completed_stages: 0,
      total_stages: 1,
      progress_percent: 80,
      error: 'The model failed.',
    },
  });

  assert.equal(markup, '');
});

test('a failed job without a saved result shows a terminal alert and retry action', () => {
  const markup = renderStatusNotice({
    job_id: 'unsaved-failure',
    message_id: 919,
    status: 'failed',
    current_stage_id: null,
    current_stage: null,
    stages: [],
    completed_stages: 3,
    total_stages: 7,
    progress_percent: 43,
    error: 'The security report could not be persisted.',
  });

  assert.match(markup, /role="alert"/);
  assert.match(markup, /Analysis failed/);
  assert.match(markup, /Failure details for Analysis failed/);
  assert.doesNotMatch(markup, /security report could not be persisted/);
  assert.match(markup, /Retry analysis/);
  assert.doesNotMatch(markup, /aria-busy="true"|Analyzing|animate-spin/);
});

test('a timed-out local-model job shows a terminal alert and retry action', () => {
  const markup = renderStatusNotice({
    job_id: 'model-timeout',
    message_id: 921,
    status: 'timeout',
    current_stage_id: 'local_llm_analysis',
    current_stage: 'Running local LLM analysis (qwen3:4b)',
    stages: [],
    completed_stages: 4,
    total_stages: 7,
    error: 'The local model request timed out.',
  });

  assert.match(markup, /role="alert"/);
  assert.match(markup, /Analysis timed out/);
  assert.match(markup, /Do not treat this content as cleared or safe/);
  assert.match(markup, /Failure details for Analysis timed out/);
  assert.doesNotMatch(markup, /The local model request timed out\./);
  assert.match(markup, /Retry analysis/);
  assert.doesNotMatch(markup, /aria-busy="true"|Analyzing|animate-spin/);
});

test('a terminal partial job without a saved result is labeled with limitations', () => {
  const markup = renderStatusNotice({
    job_id: 'unsaved-partial',
    message_id: 920,
    status: 'partial',
    current_stage_id: null,
    current_stage: null,
    stages: [],
    completed_stages: 3,
    total_stages: 7,
    progress_percent: 43,
    error: 'Attachment extraction stopped at its safe limit.',
  });

  assert.match(markup, /role="status"/);
  assert.match(markup, /Analysis completed with limitations/);
  assert.match(markup, /Do not treat this content as cleared or safe/);
  assert.match(markup, /Retry analysis/);
  assert.doesNotMatch(markup, /aria-busy="true"|Analyzing|animate-spin/);
  assert.equal(renderStatusNotice({ status: 'cancelled' }), '');
});

test('failed analysis details stay out of the progress strip and in the security result UI', () => {
  const detail = 'Inspected 0 of 23 members; 23 encrypted and 23 incomplete.';
  const duplicatedError = `The evidence indicates an untrusted ZIP container. File-inspection limitation: ${detail} The archive is not fully inspected. Attachment inspection was incomplete: ${detail} This does not establish that the attachment is safe.`;
  const normalizedError = normalizeAnalysisFailureMessage(duplicatedError);
  const markup = render(snapshot({ status: 'failed', phase: 'failed' }), {
    job: {
      job_id: 'failed-archive',
      message_id: 908,
      message_number: 7,
      status: 'failed',
      current_stage_id: null,
      current_stage: null,
      stages: [],
      completed_stages: 5,
      total_stages: 7,
      progress_percent: 71,
      error: duplicatedError,
    },
  });

  assert.equal(normalizedError.split(detail).length - 1, 1);
  assert.equal(markup, '');
  assert.doesNotMatch(markup, /Analysis stopped before all checks completed|5 of 7 stages completed|File inspection|Local model analysis/);
  assert.equal(getResultState({ analysis_status: 'failed' }).tone, 'failed');
  assert.equal(getResultState({ analysis_status: 'failed' }).action, 'Do not open yet');
  assert.match(resultModelSource, /analysis\.recommended_action/);
});

test('analysis job polling continues only for active work or new unknown-sender messages', () => {
  const terminal = snapshot({
    jobs: [{
      job_id: 'terminal', message_id: 906, message_number: 10, status: 'failed',
      current_stage_id: null, current_stage: null, stages: [],
      completed_stages: 0, total_stages: 0, progress_percent: 0, error: 'failed',
    }],
  });
  const active = snapshot({
    status: 'running',
    jobs: [{
      job_id: 'active', message_id: 907, message_number: 11, status: 'running',
      current_stage_id: 'local_llm_analysis', current_stage: 'Running model', stages: [],
      completed_stages: 0, total_stages: 0, progress_percent: 0, error: null,
    }],
  });

  assert.equal(shouldPollAnalysisJobs(terminal, 7, [], 100), false);
  assert.equal(shouldPollAnalysisJobs(null, 7, [], 100, 43, true), true);
  assert.equal(shouldPollAnalysisJobs(active, 7, [], 100), true);
  assert.equal(shouldPollAnalysisJobs(terminal, 7, [
    { message_id: 101, sender_id: 42, sender_status: 'unknown_sender' },
  ], 100, 43), true);
  assert.equal(shouldPollAnalysisJobs(terminal, 7, [
    { message_id: 101, sender_id: 42, sender_status: 'saved_contact' },
  ], 100, 43), false);
});

test('incomplete result card removes repeated archive detail and shows a concise warning', () => {
  const detail = 'Inspected 0 of 23 members; 23 encrypted and 23 incomplete.';
  const duplicated = `Summary. File-inspection limitation: ${detail} The archive is not fully inspected. Attachment inspection was incomplete: ${detail} This does not establish that the attachment is safe.`;
  const displayed = normalizeAttachmentExplanation(duplicated, detail);
  const warning = getAnalysisLimitationMessage({
    analysisPending: true,
    fileInspectionLimited: true,
    processingWarnings: false,
    resultUnavailable: false,
  });

  assert.equal(displayed.split(detail).length - 1, 0);
  assert.doesNotMatch(displayed, /Attachment inspection was incomplete/);
  assert.doesNotMatch(displayed, /not fully inspected|not established that the attachment is safe/i);
  assert.match(warning, /Do not treat it as cleared or safe/);
  assert.doesNotMatch(warning, /23|encrypted|incomplete/i);
  assert.equal((resultCardSource.match(/<p title=\{explanation\}>\{explanation\}<\/p>/g) ?? []).length, 1);
  assert.doesNotMatch(resultCardSource, /analysis\.processing_warnings\?\.\[0\]/);
  assert.doesNotMatch(resultCardSource, /analysisPending\s*\?\s*analysis\.explanation/);
});

test('archive summary uses structured counts once and preserves member-level details', () => {
  const fileAnalysis = {
    category: 'archive',
    analysis_status: 'partial',
    security_analysis: {
      archive_format: 'zip',
      archive_entry_count: 40,
      directory_count: 17,
      regular_file_members_count: 23,
      members_inspected_count: 0,
      members_encrypted_count: 23,
      members_unsupported_count: 0,
      members_skipped_count: 0,
      members_failed_count: 0,
      members_incomplete_count: 23,
      total_uncompressed_bytes_inspected: 0,
      total_uncompressed_bytes_available: 29779,
      archive_accounting: { encrypted: 23, unsupported: 0 },
      message: 'Inspected 0 of 23 members; 23 encrypted and 23 incomplete.',
      members_analyzed: [{
        filename: 'payload.bin',
        analysis_status: 'encrypted',
        size_bytes: 29779,
      }],
    },
  };
  const stats = getArchiveInspectionStats(fileAnalysis);
  const technical = omitArchiveSummaryForDisplay(fileAnalysis);

  assert.deepEqual(stats, {
    format: 'zip', entries: 40, directories: 17, fileMembers: 23, supported: null, extracted: null, inspected: 0,
    encrypted: 23, unsupported: 0, skipped: 0, failed: 0, incomplete: 23,
    bytesInspected: 0, bytesAvailable: 29779, bytesExpanded: null,
  });
  assert.equal(technical.security_analysis.message, undefined);
  assert.equal(technical.security_analysis.archive_accounting, undefined);
  assert.equal(technical.security_analysis.members_analyzed[0].filename, 'payload.bin');
  assert.equal((resultCardSource.match(/<ArchiveInspectionSummary\b/g) ?? []).length, 1);
  assert.equal((resultCardSource.match(/className="analysis-result-outcome"/g) ?? []).length, 1);
  assert.equal((outcomeCardSource.match(/<ConfidenceAssessmentSummary\b/g) ?? []).length, 1);
  assert.match(resultCardSource, /isArchiveInspectionIncomplete\(file\)/);
  assert.match(resultCardSource, /fileLimited \? security\?\.message : null/);
});

test('full backend warning details stay available in analysis details and saved reports', () => {
  assert.match(detailsModalSource, /longText\(fileAnalysis\?\.error\)/);
  assert.match(detailsModalSource, /longText\(fileSecurity\?\.message\)/);
  assert.match(detailsModalSource, /Warnings, limitations, and errors/);
  assert.match(detailsModalSource, /warnings=\{additionalWarnings\}/);
  assert.match(outcomeCardSource, /detail=\{uniqueWarnings\.join\('\\n\\n'\)\}/);
  const warnings = ['Full saved warning detail.', 'Full saved limitation detail.', 'Full saved processing error.', 'Full parser error.', 'Full security inspection message.', 'Full extraction limitation.'];
  const report = savedReport({
    processing_warnings: [warnings[0]], analysis_limitations: [warnings[1]],
    analysis_result: { processing_errors: [warnings[2]], file_analysis: {
      analysis_status: 'partial', error: warnings[3],
      security_analysis: { status: 'partial', message: warnings[4] },
      content_extraction: { status: 'partial', limitation: warnings[5] },
    } },
  });
  const markup = renderReportDetails(report);
  const html = buildReportHtml(report);
  for (const warning of warnings) {
    assert.ok(getReportPresentation(report).warnings.includes(warning), `Shared report warnings retain: ${warning}`);
    assert.ok(markup.includes(warning), `Report details retain: ${warning}`);
    assert.ok(html.includes(warning), `Printable report retains: ${warning}`);
  }
});

test('archive summary displays unsupported members separately from skipped and failed members', () => {
  const markup = renderToStaticMarkup(React.createElement(ArchiveInspectionSummary, {
    stats: {
      format: 'zip', entries: 2, directories: 0, fileMembers: 2, inspected: 1,
      encrypted: 0, unsupported: 1, skipped: 0, failed: 0, incomplete: 1,
      bytesInspected: 12, bytesAvailable: 20,
    },
  }));
  assert.match(markup, /Unsupported:/);
  assert.match(markup, /<dd[^>]*>1<\/dd>/);
  assert.match(markup, /Skipped:[\s\S]*?<dd[^>]*>0<\/dd>/);
});

test('stored archive summaries use distinct accounting for legacy skipped and unsupported counts', () => {
  const stats = getArchiveInspectionStats({
    category: 'archive',
    security_analysis: {
      archive_format: 'zip',
      members_unsupported_count: 2,
      members_skipped_count: 2,
      archive_accounting: { unsupported: 2, skipped: 0 },
    },
  });
  assert.equal(stats.unsupported, 2);
  assert.equal(stats.skipped, 0);
});

test('archive coverage distinguishes supported, extracted and inspected members without guessing missing measurements', () => {
  const file = { category: 'archive', analysis_status: 'partial', security_analysis: {
    archive_format: '7z', regular_file_members_count: 3, members_supported_count: 2,
    members_extracted_count: 2, members_inspected_count: 1, members_incomplete_count: 2,
    members_unsupported_count: 1, total_expanded_bytes: 1250,
    total_uncompressed_bytes_inspected: 1250, total_uncompressed_bytes_available: 1500,
  } };
  const stats = getArchiveInspectionStats(file);
  assert.equal(stats.supported, 2);
  assert.equal(stats.extracted, 2);
  assert.equal(stats.inspected, 1);
  assert.equal(stats.bytesExpanded, 1250);
  assert.equal(isArchiveInspectionIncomplete(file), true);
  const markup = renderToStaticMarkup(React.createElement(ArchiveInspectionSummary, { stats }));
  for (const [label, value] of [['Supported', '2'], ['Extracted', '2'], ['Inspected', '1 / 3'], ['Expanded bytes', '1,250']]) {
    assert.match(markup, new RegExp(`${label}:[\\s\\S]*?<dd[^>]*>${value}<\\/dd>`));
  }
  const legacy = getArchiveInspectionStats({ category: 'archive', security_analysis: {
    archive_format: 'rar', members_inspected_count: 1, total_uncompressed_bytes_inspected: 50,
  } });
  assert.equal(legacy.supported, null);
  assert.equal(legacy.extracted, null);
  assert.equal(legacy.bytesExpanded, null);
  const legacyMarkup = renderToStaticMarkup(React.createElement(ArchiveInspectionSummary, { stats: legacy }));
  assert.match(legacyMarkup, /Extracted:[\s\S]*?<dd[^>]*>Unavailable<\/dd>/);
  const zero = getArchiveInspectionStats({ category: 'archive', security_analysis: {
    archive_format: 'rar', members_supported_count: 0, members_extracted_count: 0, total_expanded_bytes: 0,
  } });
  assert.equal(zero.supported, 0);
  assert.equal(zero.extracted, 0);
  assert.equal(zero.bytesExpanded, 0);
});

test('archive report screens and exports preserve nested extraction failures and inspection limits', () => {
  const report = savedReport({
    analysis_status: 'partial',
    threat_assessment: { outcome: 'Unable to Determine', risk_level: 'Undetermined', recommended_action: 'Cannot Determine Safely' },
    analysis_result: { file_analysis: {
      category: 'archive', analysis_status: 'partial', file_info: { filename: 'review.7z' },
      security_analysis: { archive_format: '7z', regular_file_members_count: 2,
        members_extracted_count: 1, members_inspected_count: 0, members_incomplete_count: 2,
        members_analyzed: [
          { filename: 'nested.zip', relative_archive_path: 'documents/nested.zip', category: 'archive',
            analysis_status: 'partial', extraction_status: 'extracted',
            security_analysis: { members_analyzed: [
              { filename: 'broken.pdf', relative_archive_path: 'documents/nested.zip/broken.pdf',
                analysis_status: 'failed', extraction_status: 'partial', error: 'Member integrity check failed.',
                limitations: ['The damaged member content was not fully inspected.'] },
            ] } },
          { filename: 'private.docx', analysis_status: 'encrypted_not_inspected', extraction_status: 'not_extracted',
            message: 'A password is required to inspect this member.' },
        ] },
    } },
  });
  const markup = renderReportDetails(report);
  const html = buildReportHtml(report);
  for (const detail of ['review.7z', 'nested.zip', 'broken.pdf', 'private.docx',
    'documents/nested.zip/broken.pdf', 'Member integrity check failed.',
    'The damaged member content was not fully inspected.', 'A password is required to inspect this member.']) {
    assert.ok(markup.includes(detail), `Report screen retains: ${detail}`);
    assert.ok(html.includes(detail), `Report export retains: ${detail}`);
  }
  assert.match(markup, /Extraction status/);
  assert.match(html, /Extraction status: Partial/);
  assert.match(html, /Extraction status: Not Extracted/);
  assert.equal(getReportPresentation(report).outcome, 'Unable to Determine');
  assert.doesNotMatch(html, />No Threat Detected</);
});

test('saved nested PDF text, canonical findings and coverage render without relying on flattened parent content', () => {
  const finding = { id: 'saved-pdf-finding', kind: 'credential_request', matched_evidence: 'Send your password to verify access.',
    source_location: 'Archive member nested.zip!/docs/request.pdf, PDF page 1', explanation: 'A direct credential request was recorded.' };
  const file = { category: 'archive', analysis_status: 'partial', file_info: { filename: 'parent.rar' },
    security_analysis: { archive_format: 'rar', regular_file_members_count: 1, members_inspected_count: 0,
      members_analyzed: [{ filename: 'nested.zip', category: 'archive', analysis_status: 'partial', extraction_status: 'extracted',
        security_analysis: { members_analyzed: [{ filename: 'docs/request.pdf', category: 'pdf', analysis_status: 'partial',
          extraction_status: 'extracted', extracted_text: 'Saved PDF page text: <script>untrusted source</script>\nSend your password to verify access.',
          content_extraction: { status: 'partial', characters_retained: 107 },
          content_extraction_details: { inspection_scope: 'pdf_text_and_image_ocr', ocr_status: 'failed', configured_inspection_complete: false,
            coverage_notes: ['One PDF image could not be inspected.'] }, normalized_findings: [finding, { ...finding }],
        }] } }],
    } };
  const assessment = { outcome: 'Threat Detected', risk_level: 'Medium', recommended_action: 'Do Not Open Until Verified' };
  const report = savedReport({ analysis_status: 'partial', threat_assessment: assessment, analysis_result: { file_analysis: file } });
  const markup = renderReportDetails(report);
  const modal = renderToStaticMarkup(React.createElement(AnalysisDetailsModal, { open: true, onClose: () => {},
    analysis: { analysis_status: 'partial', processing_status: 'partial', threat_assessment: assessment, file_analysis: file } }));
  const html = buildReportHtml(report);
  for (const result of [markup, modal]) {
    assert.match(result, /aria-label="Extracted text from docs\/request.pdf"[^>]*>Saved PDF page text: &lt;script&gt;untrusted source&lt;\/script&gt;/);
    assert.ok(result.includes('parent.rar!/nested.zip!/docs/request.pdf'));
    assert.match(result, /1 canonical finding saved for this member/);
    assert.ok(result.includes('Archive member nested.zip!/docs/request.pdf, PDF page 1'));
    assert.match(result, /Configured inspection complete:[\s\S]*?No/);
    assert.match(result, /Image OCR status:[\s\S]*?Failed/);
    assert.ok(result.includes('One PDF image could not be inspected.'));
  }
  assert.match(html, /Extracted member text:\nSaved PDF page text: &lt;script&gt;untrusted source&lt;\/script&gt;/);
  assert.ok(html.includes('parent.rar!/nested.zip!/docs/request.pdf'));
  assert.match(html, /1 canonical finding saved for this member/);
  assert.match(html, /Text extraction status: Partially Analyzed/);
  assert.match(html, /Configured inspection complete: No/);
  assert.match(html, /Image OCR status: Failed/);
  assert.ok(html.includes('One PDF image could not be inspected.'));
  assert.doesNotMatch(html, /<script>untrusted source<\/script>/);
});

test('unrecorded historical confidence shows a numerical fallback and one clear explanation', () => {
  const oldValue = {
    score: null,
    display: 'Insufficient evidence',
    status: 'insufficient_evidence',
    method: 'deterministic_evidence_support_rubric_v1',
    explanation: 'Insufficient evidence evidence-support rubric: repeated rubric text.',
    criteria: {
      direct_deterministic_support: false,
      independent_cross_source_corroboration: false,
      direct_finding_count: 0,
      independent_source_count: 0,
      cross_source_match_count: 0,
    },
    interpretation: 'Not calibrated.',
  };
  const normalized = normalizeConfidenceAssessment(oldValue, 'Unable to Determine');

  assert.equal(normalized.display, '0%');
  assert.equal(normalized.score, 0);
  assert.match(normalized.explanation, /historical score not recorded/);
  assert.match(normalized.explanation, /not a finding that the content is safe/);
  assert.doesNotMatch(normalized.explanation, /evidence-support rubric|50 points|100 points/i);
  assert.equal((detailsModalSource.match(/<AnalysisOutcomeCard\b/g) ?? []).length, 1);
});

test('chat cards follow their message and Latest messages stays outside the scroll viewport', () => {
  assert.match(chatPageSource, /const chatAnalysisProgress = analysisProgress\?\.chat_id === activeChat\?\.chat_id/);
  assert.match(chatPageSource, /canApplyMessageSnapshot\(/);
  assert.match(chatPageSource, /chatId: activeChatIdRef\.current, version: messageSnapshotVersionRef\.current/);
  assert.match(chatPageSource, /if \(!snapshotIsCurrent\(snapshot\)\) return current/);
  assert.match(chatPageSource, /from '@\/utils\/messageSynchronization'/);
  const synchronizationSource = chatPageSource.slice(
    chatPageSource.indexOf('const pendingWork = createMessageSyncWork()'),
    chatPageSource.indexOf('olderPageLoaderRef.current ='),
  );
  const olderHistorySource = chatPageSource.slice(
    chatPageSource.indexOf('olderPageLoaderRef.current ='),
    chatPageSource.indexOf('START NEW CHAT'),
  );
  for (const pageLoader of [synchronizationSource, olderHistorySource]) {
    assert.match(pageLoader, /canApplyMessageSnapshot\(/);
    assert.match(pageLoader, /version: messageSnapshotVersionRef\.current/);
    assert.match(pageLoader, /if \(!snapshotIsCurrent\(/);
  }
  assert.match(chatPageSource, /id !== messageProgressRequestRef\.current \|\|\s+snapshot\.chat_id !== chatId/);
  assert.match(chatPageSource, /if \(cancelled \|\| inFlight \|\| document\.visibilityState === 'hidden'\) return/);
  assert.match(chatPageSource, /analysisJobsByMessageId\.get\(message\.message_id\)/);
  assert.doesNotMatch(chatPageSource, /<AnalysisJobStatusNotice/);
  assert.match(messageBubbleSource, /message\.analysis \|\| analysisJob \|\| retryingAnalysis/);
  assert.match(messageBubbleSource, /onRetry=\{onRetryAnalysis\}/);
  assert.match(chatPageSource, /!\['queued', 'running'\]\.includes\(event\.status\)/);
  assert.match(messageBubbleSource, /Security analysis for message \$\{message\.message_number/);
  assert.match(chatPageSource, /realtimeService\.subscribe\(/);
  assert.match(chatPageSource, /event\.type === 'analysis\.updated'/);
  assert.match(chatPageSource, /if \(!realtimeService\.isConnected\(\)\)/);
  assert.match(messageBubbleSource, /onShowDetails=\{message\.analysis/);
  assert.equal((messageBubbleSource.match(/<SecurityResultCard\b/g) ?? []).length, 1);
  assert.match(messageBubbleSource, /isUnknownSender[\s\S]*?message\.analysis[\s\S]*?<SecurityResultCard/);
  assert.doesNotMatch(chatPageSource, /waitingForThisMessage|hasSavedResult=/);
  assert.match(detailsModalSource, /<details className="min-w-0 rounded-xl/);
  assert.match(detailsModalSource, /Local AI evidence \(\{modelEvidence\.length\}\)/);
  assert.doesNotMatch(detailsModalSource, /source: 'Local AI assessment'/);
  assert.match(chatPageSource, /flex shrink-0 justify-center border-t/);
  assert.doesNotMatch(chatPageSource, /absolute bottom-4 left-1\/2/);
});

test('initial analysis status failures clear the card and live synchronization failures retain the last confirmed state', () => {
  assert.match(chatPageSource, /setAnalysisProgress\(null\);\s*setAnalysisProgressError\(\{/);
  assert.match(chatPageSource, /if \(!cancelled && activeChatIdRef\.current === chatId\)/);
  assert.match(chatPageSource, /analysisProgressFingerprint\(\w+\) !== analysisProgressFingerprint\(analysisProgressRef\.current\)/);
  assert.match(chatPageSource, /if \(batch\) restoreMessageSyncWork\(pendingWork, batch\)/);
  assert.match(chatPageSource, /timer = setTimeout\(\(\) => \{ void synchronize\(\); \}, 3_000\)/);
  assert.match(chatPageSource, /analysisProgressError\?\.chatId === activeChat\?\.chat_id/);
  assert.match(chatPageSource, /role="alert"/);
  assert.match(chatPageSource, /Could not verify analysis status/);
  assert.match(chatPageSource, /Retry status check/);
  assert.match(chatPageSource, /onClick=\{\(\) => void loadMessages\(activeChat\.chat_id\)\}/);
});

test('queued jobs show backend-confirmed queue state without a progress percentage', () => {
  const job = {
    job_id: 'queued',
    message_id: 901,
    message_number: 4,
    status: 'queued',
    current_stage_id: null,
    current_stage: null,
    stages: [
      { id: 'url_detection', label: 'Checking URLs', status: 'pending' },
      { id: 'file_inspection', label: 'File inspection', status: 'skipped' },
      { id: 'evidence_extraction', label: 'Extracting security evidence', status: 'pending' },
      { id: 'cross_verification', label: 'Cross-checking evidence', status: 'pending' },
      { id: 'local_llm_analysis', label: 'Running local LLM analysis (qwen3:4b)', status: 'pending' },
      { id: 'consistency_validation', label: 'Validating the analysis', status: 'pending' },
      { id: 'report_persistence', label: 'Saving security report', status: 'pending' },
    ],
    completed_stages: 0,
    total_stages: 7,
    progress_percent: 0,
    error: null,
  };
  const markup = render(snapshot({
    status: 'running',
    phase: 'analyzing',
    message: 'One or more analyses are queued for an analysis worker.',
  }), { job });

  assert.match(markup, /queued for an analysis worker/);
  assert.doesNotMatch(markup, /Waiting for local model capacity/);
  assert.match(markup, /Message #4/);
  assert.match(markup, /Queued/);
  assert.match(markup, /Stage progress appears when a worker starts this analysis/);
  assert.doesNotMatch(markup, /aria-valuenow=/);
  assert.doesNotMatch(markup, />0%/);
  assert.match(markup, /aria-busy="true"/);
  assert.doesNotMatch(markup, /analysis-progress-fill-active/);
  assert.equal((markup.match(/animate-spin/g) ?? []).length, 1);
  assert.doesNotMatch(markup, /width:40%|40%/);
});

test('failed jobs do not render a duplicate status card', () => {
  const job = {
    job_id: 'failed-terminal',
    message_id: 902,
    message_number: 5,
    status: 'failed',
    current_stage_id: null,
    current_stage: null,
    stages: [{ id: 'local_llm_analysis', label: 'Local model analysis', status: 'failed' }],
    completed_stages: 2,
    total_stages: 5,
    progress_percent: 40,
    error: 'Local model timed out.',
  };
  const markup = render(snapshot({ status: 'failed', phase: 'failed' }), { job });

  assert.equal(markup, '');
});

test('deleted job state does not render a progress indicator', () => {
  const job = {
    job_id: 'deleted-terminal',
    message_id: 903,
    message_number: 6,
    status: 'deleted',
    current_stage_id: null,
    current_stage: null,
    stages: [],
    completed_stages: 1,
    total_stages: 5,
    progress_percent: 20,
    error: null,
  };
  const markup = render(snapshot(), { job });

  assert.equal(markup, '');
});

test('Security Center animates real value changes and refreshes active analysis without a page reload', () => {
  assert.match(securityCenterSource, /<AnimatedNumber value=\{stat\.value\}/);
  assert.match(securityCenterSource, /activeCount > 0 \? 5_000 : 60_000/);
  assert.match(securityCenterSource, /security-center-activity-row/);
  assert.match(stylesSource, /\.security-center-card:hover/);
  assert.match(stylesSource, /\.security-center-stat-value/);
  assert.match(stylesSource, /\.security-center-status-dot-online/);
  assert.match(stylesSource, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(source, /currentJob\.elapsed_seconds/);
  assert.match(source, /Elapsed analysis time/);
});

test('saved result cards use one shared result state and missing outcomes never appear safe', () => {
  assert.equal(getResultState({ processing_status: 'completed' }).safe, false);
  assert.equal(getResultState({ processing_status: 'completed' }).headline, 'Unable to Determine');
  assert.match(detailsModalSource, /<AnalysisOutcomeCard/);
  assert.match(reportsSource, /getReportPresentation\(report\)/);
  assert.match(reportDetailsSource, /getReportPresentation\(report\)/);
  assert.match(outcomeCardSource, /const safeOutcome = outcome === 'No Threat Detected' && \(!hasLimitations \|\| scopedDocumentComplete\)/);
  assert.match(detailsModalSource, /scopedDocumentComplete=\{hasCompletedDocumentScope\(analysis\)\}/);
  assert.match(outcomeCardSource, /outcome \?\? 'Assessment unavailable'/);
  for (const report of [savedReport(), savedReport({ threat_category: 'Phishing', risk_level: 'High' }), savedReport({ analysis_result: { llm_analysis: { threat_category: 'Phishing', risk_level: 'High' } } })]) {
    assert.equal(getReportPresentation(report).outcome, 'Unable to Determine');
    assert.equal(matchesSecurityReportFilter(report, 'threats'), false);
    assert.equal(matchesSecurityReportFilter(report, 'high-risk'), false);
    assert.doesNotMatch(renderReportDetails(report), />No Threat Detected</);
  }
  const threat = savedReport({ threat_assessment: { outcome: 'Threat Detected', risk_level: 'High' } });
  assert.equal(matchesSecurityReportFilter(threat, 'threats'), true);
  assert.equal(matchesSecurityReportFilter(threat, 'high-risk'), true);
  assert.doesNotMatch(reportsSource, /assessment\?\.outcome \|\| report\.threat_category \|\|\s*'No Threat Detected'/);
});

test('Recent Activity and report cards retain permanent report IDs in their routes', () => {
  assert.match(securityCenterSource, /to=\{`\/reports\/\$\{activity\.report_id\}`\}/);
  assert.match(reportsSource, /useParams/);
  assert.match(reportsSource, /navigate\(`\/reports\/\$\{report\.report_id\}\$\{filterSearch\}`\)/);
  assert.match(reportsSource, /reportRouteUnavailable/);
});
