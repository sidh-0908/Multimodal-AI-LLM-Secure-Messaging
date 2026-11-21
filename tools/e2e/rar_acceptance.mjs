// Real HTTP uploads, persistent receiver workers and local Qwen; no API/model stubs.
import assert from 'node:assert/strict';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const option = (name, fallback) => process.argv.find(arg => arg.startsWith(`--${name}=`))?.slice(name.length + 3) ?? fallback;
const artifacts = resolve(root, option('artifacts', '.validation-archive-files/acceptance-live'));
const origin = option('api', 'http://127.0.0.1:8017');
await mkdir(artifacts, { recursive: true });
const manifest = JSON.parse(await readFile(resolve(root, option('manifest', '.validation-archive-files/acceptance-scenarios/manifest.json')), 'utf8'));
const original = {
  id: 'original', filename: '1561440539.rar',
  path: option('original', 'C:/Users/Sidhu/OneDrive/Desktop/Different  -Extensions. AI-LLM/archives/1561440539.rar'),
  expected_discovered: 1, expected_inspected: 1, expected_extracted: 1,
  expected_partial: false, expected_threat: false, minimum_findings: 0,
};
const selectedId = option('id');
const scenarios = [original, ...manifest.scenarios].filter(item => !selectedId || item.id === selectedId);
assert.ok(scenarios.length, 'Requested scenario exists');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const api = async (path, options = {}, token) => {
  const response = await fetch(origin + path, {
    ...options, signal: AbortSignal.timeout(20000),
    headers: { ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  const body = await response.json();
  assert.ok(response.ok, `${path}: HTTP ${response.status}`);
  return body;
};
const post = (path, body, token) => api(path, { method: 'POST', body: JSON.stringify(body) }, token);
const password = 'RarAcceptanceSynthetic2026!';
const sessionPath = resolve(artifacts, 'matrix-session.json');
let session;
try { session = JSON.parse(await readFile(sessionPath, 'utf8')); } catch { /* First run. */ }
if (!session) {
  const suffix = Date.now();
  session = { password };
  for (const role of ['recipient', 'sender', 'outsider']) {
    const username = `rar_acceptance_${role}_${suffix}`;
    await post('/register', { name: `RAR acceptance ${role}`, username, password });
    session[role] = await post('/login', { username, password });
  }
  const chat = await post('/chats/create', { user1_id: session.sender.user_id, user2_id: session.recipient.user_id }, session.sender.access_token);
  session.chat_id = chat.chat_id;
} else {
  for (const role of ['recipient', 'sender', 'outsider']) {
    session[role] = await post('/login', { username: session[role].username, password: session.password });
  }
}
await api('/settings/security', { method: 'PATCH', body: JSON.stringify({ ai_protection_enabled: true, unknown_sender_scanning_enabled: true }) }, session.recipient.access_token);
await writeFile(sessionPath, JSON.stringify(session, null, 2));
const resultPath = resolve(artifacts, 'matrix-results.json');
let results = [];
try { results = JSON.parse(await readFile(resultPath, 'utf8')).results; } catch { /* First run. */ }
for (const scenario of scenarios) {
  const started = performance.now();
  const bytes = await readFile(scenario.path);
  const sha256 = digest(bytes);
  // Successful saved cases can be revalidated after browser work without inference.
  if (!process.argv.includes('--force') && results.some(item => item.id === scenario.id && item.sha256 === sha256 && item.passed)) continue;
  let entry = { id: scenario.id, filename: scenario.filename, sha256, passed: false };
  try {
    const form = new FormData();
    for (const [key, value] of Object.entries({ chat_id: session.chat_id, sender_id: session.sender.user_id,
      recipient_id: session.recipient.user_id, client_message_id: randomUUID() })) form.set(key, String(value));
    form.set('file', new Blob([bytes], { type: 'application/vnd.rar' }), scenario.filename);
    const sent = await api('/messages/send-attachment', { method: 'POST', body: form }, session.sender.access_token);
    entry.message_id = sent.message_id;
    console.log(JSON.stringify({ phase: 'uploaded', id: scenario.id, message_id: sent.message_id }));
    let job;
    const deadline = Date.now() + 660000;
    while (Date.now() < deadline) {
      const snapshot = await api(`/chats/${session.chat_id}/analysis-jobs`, {}, session.recipient.access_token);
      job = snapshot.jobs.find(item => item.message_id === sent.message_id);
      if (job && !['queued', 'running'].includes(job.status)) break;
      await new Promise(resolve => setTimeout(resolve, 750));
    }
    assert.ok(job && !['queued', 'running'].includes(job.status), 'Job reaches terminal state');
    const snapshot = await api(`/messages/${session.chat_id}`, {}, session.recipient.access_token);
    const message = snapshot.messages.find(item => item.message_id === sent.message_id);
    const analysis = message?.ai_analysis;
    assert.ok(analysis, 'Receiver analysis is saved');
    const listed = await api('/reports?view=full', {}, session.recipient.access_token);
    const row = listed.reports.find(item => item.message_id === sent.message_id);
    assert.ok(row, 'Full report list returns saved report');
    const report = await api(`/reports/${row.report_id}`, {}, session.recipient.access_token);
    const file = analysis.file_analysis;
    const security = file.security_analysis;
    const findings = analysis.cross_verification.normalized_evidence;
    entry = { ...entry, report_id: report.report_id, job_status: job.status,
      model_status: analysis.model_verification_status, analysis_status: analysis.analysis_status,
      outcome: analysis.threat_assessment.outcome, risk: analysis.threat_assessment.risk_level,
      entries: security.archive_entry_count, inspected: security.members_inspected_count,
      extracted: security.members_extracted_count, findings: findings.length };
    await writeFile(resolve(artifacts, `case-${scenario.id}.json`), JSON.stringify({ scenario, job, message, report }, null, 2));
    assert.deepEqual(report.analysis_result.threat_assessment, analysis.threat_assessment);
    assert.deepEqual(report.analysis_result.cross_verification.normalized_evidence, findings);
    assert.equal(report.message_id, sent.message_id);
    assert.equal(report.recipient_id, session.recipient.user_id);
    assert.equal(security.archive_entry_count, scenario.expected_discovered);
    assert.equal(security.members_inspected_count, scenario.expected_inspected);
    assert.equal(security.members_extracted_count, scenario.expected_extracted);
    assert.ok(findings.length >= scenario.minimum_findings);
    assert.equal(analysis.model_verification_status, 'verified', 'Actual local Qwen result is verified');
    if (scenario.expected_text_marker) assert.ok(file.extracted_text.includes(scenario.expected_text_marker));
    if (scenario.expected_partial) {
      assert.ok(['partial', 'unsupported', 'failed'].includes(analysis.analysis_status));
      assert.notEqual(analysis.threat_assessment.outcome, 'No Threat Detected', 'Missing coverage cannot be cleared');
    } else {
      assert.ok(['complete', 'completed', 'completed_with_warnings'].includes(analysis.analysis_status));
      assert.equal(analysis.threat_assessment.outcome, scenario.expected_threat ? 'Threat Detected' : 'No Threat Detected');
    }
    if (scenario.id === 'original') {
      const pdf = security.members_analyzed[0];
      assert.equal(pdf.category, 'pdf');
      assert.equal(pdf.file_info.detected_type, 'PDF document');
      assert.equal(pdf.content_extraction.status, 'extracted');
      assert.ok(pdf.extracted_text.length > 1000, 'Real original PDF text is retained');
      assert.equal(pdf.content_extraction_details.configured_inspection_complete, true);
      assert.ok(file.extracted_text.includes(pdf.extracted_text), 'Report retains child PDF text');
    }
    const denied = await fetch(`${origin}/reports/${report.report_id}`, { headers: { Authorization: `Bearer ${session.outsider.access_token}` } });
    assert.equal(denied.status, 404);
    const download = await fetch(`${origin}/attachments/${encodeURIComponent(message.attachment_path)}`, { headers: { Authorization: `Bearer ${session.recipient.access_token}` } });
    assert.equal(download.status, 200);
    assert.equal(digest(Buffer.from(await download.arrayBuffer())), sha256);
    assert.equal(digest(await readFile(scenario.path)), sha256, 'Original file is unchanged');
    entry.passed = true;
  } catch (error) {
    entry.error = error.message;
  }
  entry.seconds = Math.round((performance.now() - started) / 10) / 100;
  results = [...results.filter(item => item.id !== scenario.id), entry];
  await writeFile(resultPath, JSON.stringify({ mode: 'real HTTP / persistent workers / actual local Qwen3:4b', results }, null, 2));
  console.log(JSON.stringify(entry));
}
const relevant = results.filter(item => scenarios.some(scenario => scenario.id === item.id));
console.log(JSON.stringify({ total: relevant.length, passed: relevant.filter(item => item.passed).length, failed: relevant.filter(item => !item.passed).length }));
if (relevant.length !== scenarios.length || relevant.some(item => !item.passed)) process.exitCode = 1;
