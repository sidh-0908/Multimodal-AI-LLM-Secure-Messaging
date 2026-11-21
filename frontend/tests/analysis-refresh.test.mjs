import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

function moduleUrl(source) {
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  return `data:text/javascript;base64,${Buffer.from(compiled).toString('base64')}`;
}
const source = async (file) => readFile(new URL(`../src/${file}`, import.meta.url), 'utf8');
const apiUrl = moduleUrl((await source('services/api.ts')).replace('import.meta.env.VITE_API_BASE_URL', "''"));
const refreshUrl = moduleUrl(await source('services/analysisRefresh.ts'));
const sharedUrl = moduleUrl(await source('services/sharedRequest.ts'));
const confidenceUrl = moduleUrl(await source('utils/confidence.ts'));
const displayUrl = moduleUrl(await source('utils/analysisDisplay.ts'));
const { analysisJobPollDelay, analysisProgressFingerprint, mergeConversationMessages } = await import(refreshUrl);
let sequence = 0;
async function loadService() {
  const code = (await source('services/chatService.ts'))
    .replace("from './api'", `from '${apiUrl}'`)
    .replace("from './analysisRefresh'", `from '${refreshUrl}'`)
    .replace("from './sharedRequest'", `from '${sharedUrl}'`)
    .replace("from '@/utils/confidence'", `from '${confidenceUrl}'`)
    .replace("from '@/utils/analysisDisplay'", `from '${displayUrl}'`);
  return (await import(`${moduleUrl(code)}#instance-${++sequence}`)).chatService;
}
const original = { fetch: globalThis.fetch, window: globalThis.window, storage: globalThis.localStorage };
const windowTarget = new EventTarget();
Object.assign(windowTarget, { setTimeout, clearTimeout });
globalThis.window = windowTarget;
globalThis.localStorage = { getItem: () => 'session-test' };
test.after(() => {
  globalThis.fetch = original.fetch;
  globalThis.window = original.window;
  globalThis.localStorage = original.storage;
});
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json' },
});
const flush = () => new Promise((resolve) => setImmediate(resolve));
const backendMessage = (ai_analysis) => ({
  message_id: 21, message_number: 4, chat_id: 7, sender_id: 9,
  message_text: 'Inspect this attachment', sent_at: '2026-10-23 10:00:00',
  sender_status: 'unknown_sender', ai_analysis,
});
const assessment = { outcome: 'Unable to Determine', risk_level: 'Undetermined', recommended_action: 'Do not open yet.' };
const result = {
  analysis_id: 61, report_id: 93, analysis_status: 'partial', threat_assessment: assessment,
  processing_stages: [{ id: 'local_llm_analysis', label: 'Local model', status: 'failed', detail: 'Model unavailable' }],
  processing_errors: ['Model unavailable'],
  evidence: { detected_urls: [], url_analysis: [] },
  cross_verification: { normalized_evidence: [], findings: [] },
  llm_analysis: { analysis_status: 'incomplete', explanation: 'Model unavailable', analyzed_at: '2026-10-23 10:00:01' },
};
const progress = (status = 'running', stage = 'file_inspection') => ({
  request_id: 'request-test', chat_id: 7, status, phase: status === 'running' ? 'analyzing' : 'completed',
  message: 'Actual worker status', jobs: [{
    job_id: 'job-21', message_id: 21, status, current_stage_id: stage,
    stages: [{ id: stage, status: status === 'running' ? 'running' : 'completed' }],
    elapsed_seconds: 1, error: null,
  }],
});

test('persisted message reads retain report identity, real processing details and model timestamps', async () => {
  const service = await loadService();
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return json({ chat_id: 7, messages: [backendMessage(result)] });
  };
  const [message] = await service.getMessages(7);
  assert.equal(new URL(requests[0].url).pathname, '/messages/7');
  assert.equal(new URL(requests[0].url).searchParams.get('analyze'), 'false');
  assert.equal(new URL(requests[0].url).searchParams.get('limit'), '50');
  assert.equal(requests[0].options.cache, 'no-store');
  assert.equal(requests[0].options.headers.get('Authorization'), 'Bearer session-test');
  assert.equal(message.analysis.analysis_id, 61);
  assert.equal(message.analysis.report_id, 93);
  assert.deepEqual(message.analysis.threat_assessment, assessment);
  assert.equal(message.analysis.processing_status, 'partial');
  assert.deepEqual(message.analysis.processing_errors, ['Model unavailable']);
  assert.equal(message.analysis.analyzed_at, '2026-10-23 10:00:01');
  assert.equal(message.analysis.confidence_assessment.score, 0);
  assert.match(message.analysis.confidence_assessment.explanation, /historical score not recorded/);
});

test('saved numerical confidence reaches message cards unchanged even when model interpretation is missing', async () => {
  for (const llm_analysis of [result.llm_analysis, null]) {
    const saved = { ...result, llm_analysis, confidence_score: 42,
      confidence_method: 'evidence_weighted_classification_v3',
      confidence_explanation: 'Partial inspection limits support for this assessment.',
      confidence_components: { applied_ceiling: 49 } };
    const service = await loadService();
    globalThis.fetch = async () => json({ chat_id: 7, messages: [backendMessage(saved)] });
    const [message] = await service.getMessages(7);
    assert.equal(message.analysis.confidence, 42);
    assert.equal(message.analysis.confidence_score, 42);
    assert.equal(message.analysis.confidence_assessment.score, 42);
    assert.equal(message.analysis.confidence_status, 'scored');
    assert.equal(message.analysis.confidence_explanation, saved.confidence_explanation);
    assert.equal(message.analysis.confidence_components.applied_ceiling, 49);
    assert.equal(message.analysis.confidence_assessment.criteria.direct_deterministic_support, false);
  }
});

test('persisted message reads retain original model diagnostics separately from the final assessment', async () => {
  const provisional = {
    claims_status: 'unverified_model_interpretation', source: 'local_model_before_evidence_mapping',
    threat_category: 'Phishing', risk_level: 'High', evidence: ['Unsupported model claim'],
    explanation: 'Original model reasoning.', recommended_action: 'Do not open',
  };
  const saved = {
    ...result,
    llm_analysis: { ...result.llm_analysis, threat_category: 'Unknown', risk_level: 'Undetermined',
      recommended_action: 'Cannot Determine Safely', evidence: [], provisional_model_assessment: provisional },
  };
  const service = await loadService();
  globalThis.fetch = async () => json({ chat_id: 7, messages: [backendMessage(saved)] });
  const [message] = await service.getMessages(7);
  assert.deepEqual(message.analysis.provisional_model_assessment, provisional);
  assert.deepEqual(message.analysis.threat_assessment, assessment);
  assert.equal(message.analysis.threat_category, 'Unknown');
  assert.equal(message.analysis.risk_level, 'Undetermined');
  assert.equal(message.analysis.recommended_action, 'Cannot Determine Safely');
  assert.deepEqual(message.analysis.evidence_items, []);
  assert.deepEqual(message.analysis.evidence, []);
});

test('invalid or cross-conversation snapshots fail without silently clearing current data', async () => {
  const service = await loadService();
  globalThis.fetch = async () => json({ chat_id: 8, messages: [backendMessage(result)] });
  await assert.rejects(service.getMessages(7), /invalid conversation snapshot/);
  globalThis.fetch = async () => json({ chat_id: 7, messages: [{ ...backendMessage(result), chat_id: 8 }] });
  await assert.rejects(service.getMessages(7), /invalid conversation snapshot/);
  globalThis.fetch = async () => json({ chat_id: 8, jobs: [] });
  await assert.rejects(service.getAnalysisJobs(7), /invalid analysis job status/);
});

test('conversation lists retain incoming attachment metadata independently from the last outgoing message', async () => {
  const service = await loadService();
  const requests = [];
  const incoming = {
    message_id: 21, message_text: 'Review this document', attachment_name: 'Quarterly Report.PDF',
    attachment_type: 'application/pdf', sent_at: '2026-10-24 10:00:00', preview_truncated: true,
  };
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return json({ chats: [{
      chat_id: 7, participant_id: 9, participant_name: null, participant_username: null,
      participant_active: true, classification: 'unknown_sender', last_message: 'My reply',
      last_message_time: '2026-10-24 10:05:00', latest_incoming: incoming, unread_count: 2,
    }] });
  };
  const [chat] = await service.getChats();
  assert.equal(requests.length, 1);
  assert.equal(new URL(requests[0].url).pathname, '/chats');
  assert.equal(requests[0].options.cache, 'no-store');
  assert.deepEqual(chat.latest_incoming, incoming);
  assert.equal(chat.last_message, 'My reply');
  assert.equal(chat.participant_id, 9);
  assert.equal(chat.participant_name, undefined);
  assert.equal(chat.participant_username, undefined);
  assert.equal(chat.unread_count, 2);
});

test('cancelling an obsolete conversation consumer preserves the shared read and fresh reloads', async () => {
  const service = await loadService();
  let complete;
  let transportSignal;
  let calls = 0;
  globalThis.fetch = async (_url, options) => {
    calls += 1;
    transportSignal = options.signal;
    return calls === 1 ? new Promise((resolve) => { complete = resolve; }) : json({ chats: [] });
  };
  const controller = new AbortController();
  const obsolete = service.getChats({ signal: controller.signal });
  controller.abort();
  await assert.rejects(obsolete, { name: 'AbortError' });
  const live = service.getChats();
  assert.equal(calls, 1);
  assert.equal(transportSignal.aborted, false);
  complete(json({ chats: [{ chat_id: 7, participant_id: 9, classification: 'unknown_sender' }] }));
  assert.equal((await live)[0].chat_id, 7);
  assert.deepEqual(await service.getChats({ force: true }), []);
  assert.equal(calls, 2, 'a settled list cannot hide changes from a later reload');
  const cancelled = new AbortController();
  cancelled.abort();
  await assert.rejects(service.getChats({ signal: cancelled.signal }), { name: 'AbortError' });
  assert.equal(calls, 2, 'an already-cancelled consumer cannot start a read');
});

test('conversation merge prevents older analyses from replacing newer results and clears removed reports', () => {
  const current = [{ message_id: 21, chat_id: 7, analysis: { analysis_id: 61, report_id: 93 } }];
  const old = [{ ...current[0], analysis: { analysis_id: 60, report_id: 91 } }];
  assert.equal(mergeConversationMessages(current, old), current);
  assert.equal(mergeConversationMessages(current, [{ ...current[0], analysis: undefined }])[0].analysis, undefined);
  assert.equal(mergeConversationMessages(current, [{ ...current[0], analysis: undefined }], true), current);
  assert.equal(mergeConversationMessages(current, [{ ...current[0], sender_status: 'saved_contact' }], true)[0].analysis, undefined);
  assert.equal(mergeConversationMessages(current, structuredClone(current)), current);
  assert.deepEqual(mergeConversationMessages(current, []), []);
  const justSent = { message_id: 22, chat_id: 7, content: 'Sent during snapshot fetch' };
  assert.deepEqual(mergeConversationMessages([...current, justSent], current, false, new Set([21])), [...current, justSent]);
});

test('job polling backoff is bounded, and elapsed seconds do not reset stage backoff', () => {
  assert.equal(analysisJobPollDelay(0), 1_000);
  assert.equal(analysisJobPollDelay(1), 1_600);
  assert.equal(analysisJobPollDelay(100), 8_000);
  assert.equal(analysisJobPollDelay(0, 1), 3_000);
  assert.equal(analysisJobPollDelay(0, 100), 30_000);
  const first = progress();
  const elapsed = structuredClone(first);
  elapsed.jobs[0].elapsed_seconds = 15;
  assert.equal(analysisProgressFingerprint(first), analysisProgressFingerprint(elapsed));
  assert.notEqual(analysisProgressFingerprint(first), analysisProgressFingerprint(progress('running', 'evidence_extraction')));
});

test('refresh polls actual stages with backoff, resets on stage changes, and stops at terminal state', async () => {
  const service = await loadService();
  const timers = new Map();
  let timerId = 0;
  windowTarget.setTimeout = (callback, delay) => {
    const id = ++timerId;
    timers.set(id, { callback, delay });
    return id;
  };
  windowTarget.clearTimeout = (id) => timers.delete(id);
  const advance = async (delay) => {
    const timer = [...timers].find(([, value]) => value.delay === delay);
    assert.ok(timer, `Expected next polling delay ${delay}`);
    timers.delete(timer[0]);
    timer[1].callback();
    await flush();
  };
  let resolvePost;
  let polls = 0;
  const snapshots = [progress(), progress(), progress('running', 'evidence_extraction'), progress('completed')];
  const seen = [];
  globalThis.fetch = async (url, options) => {
    if (url.endsWith('/settings/application')) return json({ analysis_request_timeout_seconds: 630 });
    if (options.method === 'POST') return new Promise((resolve) => { resolvePost = resolve; });
    assert.match(url, /\/analysis-progress\//);
    assert.equal(options.cache, 'no-store');
    return json(snapshots[polls++]);
  };
  try {
    const pending = service.refreshAnalysis(21, { onProgress: (snapshot) => seen.push(snapshot) });
    await flush();
    await advance(450);
    await advance(1_000);
    await advance(1_600);
    await advance(1_000);
    assert.equal(polls, 4);
    assert.equal([...timers.values()].filter(({ delay }) => delay < 8_000).length, 0);
    resolvePost(json(backendMessage(result)));
    assert.equal((await pending).analysis.report_id, 93);
    assert.equal(polls, 4);
    assert.equal(seen.at(-1).status, 'completed');
    assert.equal(timers.size, 0);
  } finally {
    windowTarget.setTimeout = setTimeout;
    windowTarget.clearTimeout = clearTimeout;
  }
});

test('aborting obsolete refresh requests cancels HTTP and suppresses late progress', async () => {
  const service = await loadService();
  const controller = new AbortController();
  let calls = 0;
  let progressEvents = 0;
  globalThis.fetch = async (_url, options) => {
    calls += 1;
    return new Promise((_resolve, reject) => {
      options.signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true });
    });
  };
  const pending = service.refreshAnalysis(21, { signal: controller.signal, onProgress: () => { progressEvents += 1; } });
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  assert.equal(calls, 1);
  assert.equal(progressEvents, 0);
  await assert.rejects(service.refreshAnalysis(21, { signal: controller.signal }), { name: 'AbortError' });
  assert.equal(calls, 1);
});
