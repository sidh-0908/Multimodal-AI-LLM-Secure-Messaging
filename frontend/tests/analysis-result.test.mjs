import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/utils/analysisResult.ts', import.meta.url), 'utf8');
const displaySource = await readFile(new URL('../src/utils/analysisDisplay.ts', import.meta.url), 'utf8');
const displayCode = ts.transpileModule(displaySource, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
const displayUrl = `data:text/javascript;base64,${Buffer.from(displayCode).toString('base64')}`;
const code = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText
  .replace("from '@/utils/analysisDisplay'", `from '${displayUrl}'`);
const { getResultState, getResultEvidence, hasCompletedDocumentScope } = await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const assessed = (outcome, extra = {}) => ({ processing_status: 'completed', threat_assessment: { outcome, risk_level: 'Low', recommended_action: 'May Open' }, ...extra });

test('all seven presentation states come from actual assessment and job status', () => {
  const cases = [
    [assessed('No Threat Detected'), undefined, 'safe'],
    [assessed('Threat Detected', { threat_category: 'Suspicious Link' }), undefined, 'suspicious'],
    [assessed('Threat Detected', { threat_category: 'Phishing' }), undefined, 'threat'],
    [assessed('Unable to Determine'), undefined, 'uncertain'],
    [assessed('Unable to Determine', { processing_status: 'partial' }), undefined, 'partial'],
    [{ processing_status: 'unsupported' }, undefined, 'unsupported'],
    [{}, { status: 'running', stages: [] }, 'progress'],
  ];
  for (const [analysis, job, tone] of cases) assert.equal(getResultState(analysis, job).tone, tone);
});

test('missing, partial, failed, and unsupported inspection never grants safe clearance', () => {
  for (const status of [undefined, 'partial', 'failed', 'unsupported', 'completed_with_warnings']) {
    const state = getResultState(assessed('No Threat Detected', { processing_status: status }));
    assert.equal(state.safe, false);
    assert.notEqual(state.headline, 'No Threat Detected');
    assert.equal(state.action, 'Do not open yet');
  }
  assert.equal(getResultState({}).badge, 'STATUS UNAVAILABLE');
  assert.equal(getResultState({}).risk, 'Undetermined');
  assert.equal(getResultState(assessed('No Threat Detected'), undefined, true).safe, false);
  const modelOnly = getResultState(assessed('No Threat Detected', { processing_status: undefined, analysis_status: 'complete' }));
  assert.equal(modelOnly.safe, false);
  assert.equal(modelOnly.badge, 'STATUS UNAVAILABLE');
});

test('an incomplete file can still retain a confirmed threat and its backend risk', () => {
  const analysis = assessed('Threat Detected', { processing_status: 'partial', threat_category: 'Phishing' });
  analysis.threat_assessment.risk_level = 'High';
  const state = getResultState(analysis);
  assert.equal(state.headline, 'Phishing');
  assert.equal(state.badge, 'PARTIAL ANALYSIS');
  assert.equal(state.risk, 'High');
  assert.equal(state.action, 'Do not open yet');
  for (const processing_status of ['failed', 'unsupported']) {
    const limited = getResultState({ ...analysis, processing_status });
    assert.equal(limited.tone, 'threat');
    assert.equal(limited.headline, 'Phishing');
    assert.equal(limited.status, processing_status);
    assert.equal(limited.safe, false);
  }
});

test('real refresh requests immediately show progress; cancelled jobs remain distinct', () => {
  assert.equal(getResultState(assessed('No Threat Detected'), undefined, false, true).tone, 'progress');
  assert.equal(getResultState({}, { status: 'cancelled', stages: [] }).headline, 'Analysis Cancelled');
  assert.equal(getResultState({}, { status: 'deleted', stages: [] }).badge, 'UNAVAILABLE');
});

test('stored partial inspection takes precedence over a failed model job', () => {
  const analysis = assessed('Unable to Determine', { processing_status: 'partial', analysis_status: 'incomplete' });
  const job = { status: 'failed', stages: [{ id: 'local_llm_analysis', label: 'Local model', status: 'failed' }], error: 'Model unavailable' };
  const state = getResultState(analysis, job);
  assert.equal(state.tone, 'partial');
  assert.equal(state.badge, 'PARTIAL ANALYSIS');
  assert.equal(state.status, 'partial');
  assert.equal(state.headline, 'Unable to Determine');
});

test('canonical backend IDs deduplicate multiple observations and control evidence counts', () => {
  const item = { id: 'stable-id', source: 'document', kind: 'url', matched_evidence: 'https://example.com/account', provenance: [] };
  const result = getResultEvidence({ cross_verification: { normalized_evidence: [item, { ...item, source: 'url check' }] }, evidence: ['Same finding repeated by the model'] });
  assert.equal(result.length, 1);
  assert.equal(result[0].id, 'stable-id');
  assert.equal(getResultEvidence({ cross_verification: { normalized_evidence: [] }, evidence: ['Unverified model finding'] }).length, 0);
});

test('legacy evidence text is deduplicated without inventing severity or findings', () => {
  const result = getResultEvidence({ evidence_items: [{ source: 'Static URL check', text: 'Account path detected', kind: 'deterministic' }, { source: 'Local AI', text: ' account  PATH detected ', kind: 'local_ai' }] });
  assert.equal(result.length, 1);
  assert.equal(result[0].severity, undefined);
  assert.equal(getResultEvidence({}).length, 0);
});

test('provisional model claims cannot change the verdict, risk, action or verified evidence', () => {
  const provisional = {
    claims_status: 'unverified_model_interpretation', source: 'local_model_before_evidence_mapping',
    threat_category: 'Phishing', risk_level: 'Critical', evidence: ['Invented model finding'],
    explanation: 'The model suspects phishing.', recommended_action: 'Quarantine immediately',
  };
  for (const outcome of ['Unable to Determine', 'No Threat Detected', 'Threat Detected']) {
    const analysis = assessed(outcome, {
      threat_category: outcome === 'Threat Detected' ? 'Credential Theft' : 'Unknown',
      processing_status: outcome === 'Unable to Determine' ? 'partial' : 'completed',
      cross_verification: { normalized_evidence: [] },
    });
    const baselineState = getResultState(analysis);
    const baselineEvidence = getResultEvidence(analysis);
    for (const claim of [provisional, { ...provisional, threat_category: 'No Threat Detected', risk_level: 'Low', recommended_action: 'May Open' }]) {
      const withDiagnostics = { ...analysis, provisional_model_assessment: claim };
      assert.deepEqual(getResultState(withDiagnostics), baselineState);
      assert.deepEqual(getResultEvidence(withDiagnostics), baselineEvidence);
    }
  }
});

const completedArchive = (count = 1) => ({
  processing_status: 'completed_with_warnings', analysis_status: 'completed_with_warnings',
  model_verification_status: 'verified', llm_analysis: { analysis_status: 'complete' },
  threat_assessment: { outcome: 'No Threat Detected', risk_level: 'Low', scope: 'inspected_archive_content',
    recommended_action: 'Review Inspected Scope', attachment_safety: 'not_assessed', analysis_status: 'completed_with_warnings' },
  processing_warnings: ['OCR covers text only.'],
  file_analysis: { category: 'archive', analysis_status: 'analyzed', content_extraction_status: 'extracted',
    content_extraction_details: { status: 'extracted', configured_inspection_complete: true,
      coverage_notes: ['OCR covers text only.'] },
    security_analysis: { member_count_known: true, regular_file_members_count: count,
      members_extracted_count: count, members_inspected_count: count, members_incomplete_count: 0,
      members_encrypted_count: 0, members_unsupported_count: 0, members_skipped_count: 0, members_failed_count: 0 },
  },
});

test('complete scoped archive inspection retains coverage notes for populated and empty archives', () => {
  for (const count of [0, 1, 3]) {
    const analysis = completedArchive(count);
    assert.equal(hasCompletedDocumentScope(analysis), true);
    assert.equal(getResultState(analysis).headline, 'No Threat Detected');
    assert.equal(getResultState(analysis).action, 'Review Inspected Scope');
    assert.equal(getResultState(analysis).hasLimitation, true);
  }
  const threat = completedArchive();
  Object.assign(threat.threat_assessment, { outcome: 'Threat Detected', risk_level: 'High',
    scope: 'observed_archive_content', recommended_action: 'Do Not Open' });
  assert.equal(hasCompletedDocumentScope(threat), true);
  assert.equal(getResultState(threat).tone, 'threat');
});

test('scoped archive completion requires measured integer counts and zero measured limitations', () => {
  const countFields = ['regular_file_members_count', 'members_extracted_count', 'members_inspected_count'];
  const limitFields = ['members_incomplete_count', 'members_encrypted_count', 'members_unsupported_count',
    'members_skipped_count', 'members_failed_count'];
  const changes = [
    ...countFields.flatMap((field) => [undefined, null, -1, true, '1', 0.5, NaN, Infinity, 2]
      .map((value) => ({ [field]: value }))),
    ...limitFields.flatMap((field) => [undefined, null, false, '0', -1, 0.5, 1]
      .map((value) => ({ [field]: value }))),
    ...[undefined, null, false].map((value) => ({ member_count_known: value })),
    { regular_file_members_count: 0.5, members_extracted_count: 0.5, members_inspected_count: 0.5 },
    { members_extracted_count: 0 }, { container_password_required: true }, { content_inspection: 'metadata_only' },
    ...['analysis_status', 'status'].flatMap((field) => ['partial', 'failed', 'unsupported', 'timeout', 'encrypted', 'unknown']
      .map((value) => ({ [field]: value }))),
  ];
  for (const change of changes) {
    const analysis = completedArchive();
    Object.assign(analysis.file_analysis.security_analysis, change);
    assert.equal(hasCompletedDocumentScope(analysis), false, JSON.stringify(change));
    assert.equal(getResultState(analysis).safe, false, JSON.stringify(change));
    assert.equal(getResultState(analysis).headline, 'Unable to Determine', JSON.stringify(change));
  }
  for (const value of [undefined, null, false]) {
    const analysis = completedArchive();
    analysis.file_analysis.content_extraction_details.configured_inspection_complete = value;
    assert.equal(hasCompletedDocumentScope(analysis), false);
  }
});
