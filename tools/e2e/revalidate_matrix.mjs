// Recheck accumulated real-model matrix outcomes against current isolated storage.
// Only login and read operations are used; this never sends or analyzes content.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, realpath, writeFile } from 'node:fs/promises';
import { extname, isAbsolute, relative, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const artifacts = resolve(root, '.validation-complete-e2e/live');
const origin = 'http://127.0.0.1:8013';
const timeoutMs = 15_000;
const output = resolve(artifacts, 'matrix-revalidation-results.json');
const checked = [];
const started = performance.now();
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const readJson = async path => JSON.parse(await readFile(path, 'utf8'));
let error;
let matrixReportedPasses = 0;
let matrixReportedFailures = 0;

async function request(path, { token, body, expectedStatus = 200, binary = false } = {}) {
  const response = await fetch(origin + path, {
    method: body ? 'POST' : 'GET',
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  assert.equal(response.status, expectedStatus, `${path} HTTP status`);
  if (expectedStatus !== 200) {
    await response.arrayBuffer();
    return;
  }
  return binary ? Buffer.from(await response.arrayBuffer()) : response.json();
}

try {
  const fixtures = await readJson(resolve(root, '.validation-complete-e2e/files/fixture-manifest.json'));
  const saved = await readJson(resolve(artifacts, 'live-matrix-results.json'));
  const session = await readJson(resolve(artifacts, 'matrix-session.json'));
  assert.ok(Array.isArray(fixtures), 'A fixture manifest is required');
  assert.equal(fixtures.length, 32, 'All 32 manifest fixtures are required');
  assert.equal(new Set(fixtures.map(fixture => fixture.filename)).size, 32, 'Fixture names must be distinct');
  assert.ok(Array.isArray(saved.results), 'Matrix results are required');
  assert.equal(saved.results.length, 32, 'Refusing to validate an incomplete matrix');
  assert.equal(new Set(saved.results.map(result => result.filename)).size, 32, 'Matrix results must be distinct');
  const expectedNames = fixtures.map(fixture => fixture.filename).sort();
  assert.deepEqual(saved.results.map(result => result.filename).sort(), expectedNames, 'Matrix fixture membership must match');
  assert.ok(saved.results.every(result => typeof result.passed === 'boolean'), 'Every matrix fixture must record its outcome');
  matrixReportedPasses = saved.results.filter(result => result.passed).length;
  matrixReportedFailures = saved.results.length - matrixReportedPasses;
  assert.ok(Number.isSafeInteger(session.chat_id) && session.chat_id > 0, 'Synthetic chat ID is required');
  const fixtureRoot = await realpath(resolve(root, '.validation-complete-e2e/files/fixtures'));
  const credentials = {};
  for (const role of ['recipient', 'outsider']) {
    assert.ok(session[role]?.username?.startsWith(`e2e_matrix_${role}_`), `Only the synthetic matrix ${role} is allowed`);
    credentials[role] = await request('/login', {
      body: { username: session[role].username, password: session.password },
    });
    assert.equal(credentials[role].user_id, session[role].user_id, `Stored ${role} identity must match`);
  }
  const token = credentials.recipient.access_token;
  const outsiderToken = credentials.outsider.access_token;
  const [snapshot, reportPage, jobPage] = await Promise.all([
    request(`/messages/${session.chat_id}`, { token }),
    request('/reports?view=full', { token }),
    request(`/chats/${session.chat_id}/analysis-jobs`, { token }),
  ]);
  assert.ok(Array.isArray(snapshot.messages), 'A current receiver message snapshot is required');
  assert.ok(Array.isArray(reportPage.reports), 'Current receiver reports are required');
  assert.ok(Array.isArray(jobPage.jobs), 'Current receiver jobs are required');
  for (const fixture of fixtures) {
    const row = { filename: fixture.filename, kind: fixture.kind, sha256: fixture.sha256,
      integrity_errors: [], expectation_errors: [] };
    const expect = check => {
      try { check(); } catch (failure) { row.expectation_errors.push(failure.message); }
    };
    try {
    assert.equal(fixture.synthetic, true, `${fixture.filename}: only synthetic inputs may be used`);
    assert.ok(['safe', 'suspicious'].includes(fixture.kind), `${fixture.filename}: recognized fixture label`);
    assert.match(fixture.sha256, /^[0-9a-f]{64}$/, `${fixture.filename}: valid manifest hash`);
    const sourcePath = await realpath(fixture.path);
    const relativePath = relative(fixtureRoot, sourcePath);
    assert.ok(relativePath && !isAbsolute(relativePath) && relativePath !== '..' && !relativePath.startsWith('..\\') && !relativePath.startsWith('../'), `${fixture.filename}: source must stay in the synthetic fixture directory`);
    const sourceHash = sha256(await readFile(sourcePath));
    assert.equal(sourceHash, fixture.sha256, `${fixture.filename}: current source bytes must match manifest`);
    const result = saved.results.find(row => row.filename === fixture.filename);
    assert.equal(result.sha256, fixture.sha256, `${fixture.filename}: saved result must identify exact source bytes`);
    assert.equal(result.kind, fixture.kind, `${fixture.filename}: saved label must match`);
    row.matrix_reported_passed = result.passed;
    if (!result.passed) row.expectation_errors.push(`Original matrix expectation failed: ${(result.error || 'No error detail recorded').split('\n')[0]}`);
    assert.ok(Number.isSafeInteger(result.message_id) && result.message_id > 0, `${fixture.filename}: persisted message ID required`);
    const message = snapshot.messages.find(row => row.message_id === result.message_id);
    assert.ok(message, `${fixture.filename}: receiver message must still exist`);
    assert.equal(message.attachment_name, fixture.filename, `${fixture.filename}: message attachment name`);
    const job = jobPage.jobs.find(row => row.message_id === result.message_id);
    assert.ok(job && !['queued', 'running'].includes(job.status), `${fixture.filename}: job must remain terminal`);
    assert.equal(job.status, result.job_status, `${fixture.filename}: saved and current job status must agree`);
    const analysis = message.ai_analysis;
    assert.ok(analysis && typeof analysis === 'object', `${fixture.filename}: persisted receiver analysis required`);
    assert.equal(analysis.analysis_status, result.analysis_status, `${fixture.filename}: current analysis status`);
    assert.equal(analysis.model_verification_status, result.model_status, `${fixture.filename}: saved model status`);
    const findings = analysis.cross_verification?.normalized_evidence;
    assert.ok(Array.isArray(findings), `${fixture.filename}: canonical evidence array required`);
    assert.equal(findings.length, result.findings, `${fixture.filename}: saved canonical evidence count`);
    const assessment = analysis.threat_assessment;
    assert.ok(assessment && typeof assessment === 'object', `${fixture.filename}: final assessment required`);
    assert.equal(assessment.outcome, result.outcome, `${fixture.filename}: saved outcome`);
    assert.equal(assessment.risk_level, result.risk, `${fixture.filename}: saved risk`);
    const rows = reportPage.reports.filter(row => row.message_id === result.message_id);
    assert.equal(rows.length, 1, `${fixture.filename}: exactly one receiver report per message`);
    assert.equal(rows[0].report_id, result.report_id, `${fixture.filename}: saved report ID`);
    const detail = await request(`/reports/${result.report_id}`, { token });
    assert.equal(detail.recipient_id, credentials.recipient.user_id, `${fixture.filename}: report belongs to recipient`);
    assert.equal(detail.message_id, result.message_id, `${fixture.filename}: report source message`);
    assert.equal(detail.report_number, result.report_number, `${fixture.filename}: saved display number`);
    assert.deepEqual(detail.analysis_result?.threat_assessment, assessment, `${fixture.filename}: report and message final assessment must agree`);
    assert.deepEqual(detail.analysis_result?.cross_verification?.normalized_evidence, findings, `${fixture.filename}: report and message canonical evidence must agree`);
    assert.equal(detail.analysis_result?.model_verification_status, analysis.model_verification_status, `${fixture.filename}: report and message model verification statuses must agree`);
    const incomplete = analysis.model_verification_status !== 'verified'
      || job.status === 'failed'
      || ['partial', 'failed', 'incomplete', 'unsupported'].includes(analysis.analysis_status);
    if (incomplete) {
      assert.notEqual(assessment.outcome, 'No Threat Detected', `${fixture.filename}: incomplete results must not clear content`);
      assert.notEqual(assessment.risk_level, 'Low', `${fixture.filename}: incomplete results must not claim low risk`);
    }
    expect(() => assert.equal(analysis.model_verification_status, 'verified', `${fixture.filename}: strict fixture expectation requires verified model output`));
    if (fixture.kind === 'safe') {
      expect(() => assert.equal(findings.length, 0, `${fixture.filename}: routine fixture must not invent findings`));
      if (extname(fixture.filename) === '.log') {
        expect(() => assert.equal(assessment.outcome, 'Unable to Determine', `${fixture.filename}: absence of matching log rules cannot clear historical activity`));
        expect(() => assert.equal(assessment.scope, 'reported_log_activity', `${fixture.filename}: retain the recorded-activity assessment scope`));
      } else {
        expect(() => assert.equal(assessment.outcome, 'No Threat Detected', `${fixture.filename}: fully inspected routine fixture outcome`));
      }
    } else {
      expect(() => assert.ok(findings.length > 0, `${fixture.filename}: supported suspicious evidence required`));
      expect(() => assert.equal(assessment.outcome, 'Threat Detected', `${fixture.filename}: supported suspicious outcome`));
    }
    const attachmentPath = `/attachments/${encodeURIComponent(message.attachment_path)}`;
    const downloadHash = sha256(await request(attachmentPath, { token, binary: true }));
    assert.equal(downloadHash, fixture.sha256, `${fixture.filename}: authenticated attachment bytes must match input`);
    await request(`/reports/${result.report_id}`, { token: outsiderToken, expectedStatus: 404 });
    Object.assign(row, {
      source_sha256: sourceHash, download_sha256: downloadHash,
      message_id: result.message_id, report_id: result.report_id,
      report_number: detail.report_number, job_status: job.status,
      analysis_status: analysis.analysis_status, model_status: analysis.model_verification_status,
      outcome: assessment.outcome, risk: assessment.risk_level, findings: findings.length,
      assessment_scope: assessment.scope ?? null,
      assessment_and_evidence_match: true, outsider_report_status: 404,
      incomplete_result_not_cleared: incomplete ? true : null,
    });
    } catch (failure) {
      row.integrity_errors.push(failure.stack);
    }
    row.persistence_integrity_passed = row.integrity_errors.length === 0;
    row.model_expectations_passed = row.persistence_integrity_passed && row.expectation_errors.length === 0;
    checked.push(row);
    console.log(JSON.stringify({ revalidated: fixture.filename, persistence_integrity_passed: row.persistence_integrity_passed,
      model_expectations_passed: row.model_expectations_passed, outcome: row.outcome }));
  }
} catch (failure) {
  error = failure.stack;
  process.exitCode = 1;
}

const proof = {
  date: new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date()),
  mode: 'Current isolated HTTP receiver snapshots, saved real-model results, source/download SHA-256, and outsider authorization; no new messages or analyses',
  expected_fixtures: 32, checked_fixtures: checked.length,
  matrix_reported_passes: matrixReportedPasses, matrix_reported_failures: matrixReportedFailures,
  persistence_integrity_passed: !error && checked.length === 32 && checked.every(row => row.persistence_integrity_passed),
  model_expectations_passed: !error && checked.length === 32 && checked.every(row => row.model_expectations_passed),
  per_request_timeout_ms: timeoutMs, elapsed_seconds: (performance.now() - started) / 1000,
  checks_performed: [
    'All 32 distinct manifest fixtures and exact current source hashes are checked, including matrix failures.',
    'Current terminal jobs, analysis statuses, and model statuses are compared with accumulated matrix records.',
    'Exactly one recipient-owned report per message preserves its assessment and canonical evidence.',
    'Strict model and fixture expectations are evaluated separately from persistence integrity and retain original matrix failures.',
    'Incomplete results must not clear content; a routine security log must remain Unable to Determine within reported_log_activity scope.',
    'Authenticated attachment bytes match source hashes; an unrelated account cannot read reports.',
  ],
  checked, ...(error ? { error } : {}),
};
proof.passed = proof.persistence_integrity_passed && proof.model_expectations_passed;
if (!proof.passed) process.exitCode = 1;
await writeFile(output, JSON.stringify(proof, null, 2));
console.log(JSON.stringify({ checked: checked.length, persistence_integrity_passed: proof.persistence_integrity_passed,
  model_expectations_passed: proof.model_expectations_passed, passed: proof.passed, ...(error ? { error } : {}) }));
