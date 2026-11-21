// Bounded live read latency measurements against the isolated synthetic E2E API.
// Existing background analysis is observed; this harness never submits a job.
import assert from 'node:assert/strict';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';

const root = resolve(import.meta.dirname, '../..');
const artifacts = resolve(root, '.validation-complete-e2e/live');
const origin = 'http://127.0.0.1:8013';
const session = JSON.parse(await readFile(resolve(artifacts, 'matrix-session.json'), 'utf8'));
assert.ok(Number.isSafeInteger(session.chat_id) && session.chat_id > 0, 'Synthetic chat ID is required');
assert.ok(session.recipient?.username?.startsWith('e2e_matrix_recipient_'), 'Only the matrix synthetic account is allowed');
const timeoutMs = 9_000;
const targetP95Ms = 1_000;
const iterations = 20;
const concurrency = 4;
const samples = [];
const observations = [];
const started = performance.now();
let token = session.recipient.access_token;
let reauthenticated = false;
let fatalError;

async function request(path, { method = 'GET', body, authenticated = true } = {}) {
  const response = await fetch(origin + path, {
    method,
    signal: AbortSignal.timeout(timeoutMs),
    headers: {
      ...(authenticated ? { Authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const value = await response.json();
  return { status: response.status, value };
}

const routes = [
  { name: 'message snapshot', path: `/messages/${session.chat_id}`, valid: value => Array.isArray(value?.messages) },
  { name: 'report summary', path: '/reports?view=summary&limit=40', valid: value => Array.isArray(value?.reports) && Number.isSafeInteger(value.total_count) },
  { name: 'Security Center', path: '/security-center/summary', valid: value => Number.isSafeInteger(value?.reports) && Array.isArray(value.active_jobs) },
  { name: 'account preferences', path: '/settings/security', valid: value => typeof value?.ai_protection_enabled === 'boolean' },
];

async function observe(phase) {
  const jobs = await request(`/chats/${session.chat_id}/analysis-jobs`);
  assert.equal(jobs.status, 200, 'Read the current receiver jobs');
  assert.ok(Array.isArray(jobs.value.jobs), 'Receiver jobs response must be valid');
  const active = jobs.value.jobs.filter(job => ['queued', 'running'].includes(job.status));
  const runningStages = active.flatMap(job => (job.stages || [])
    .filter(stage => stage.status === 'running')
    .map(stage => ({ id: stage.id, label: stage.label, message_id: job.message_id })));
  const value = {
    phase,
    elapsed_ms: performance.now() - started,
    active_job_count: active.length,
    active_jobs: active.map(job => ({ message_id: job.message_id, status: job.status, current_stage_id: job.current_stage_id, current_stage: job.current_stage })),
    running_stages: runningStages,
    model_stage_running: runningStages.some(stage => /model|llm/i.test(`${stage.id} ${stage.label}`)),
  };
  observations.push(value);
  return value;
}

async function measure(route, phase, iteration) {
  const tick = performance.now();
  let sample;
  try {
    const { status, value } = await request(route.path);
    sample = {
      phase, iteration, route: route.name, path: route.path,
      status, elapsed_ms: performance.now() - tick,
      valid_response: status === 200 && route.valid(value),
    };
    if (route.name === 'message snapshot') sample.returned_rows = value.messages?.length;
    if (route.name === 'report summary') {
      sample.returned_rows = value.reports?.length;
      sample.total_rows = value.total_count;
    }
  } catch (error) {
    sample = { phase, iteration, route: route.name, path: route.path, status: null, elapsed_ms: performance.now() - tick, valid_response: false, error: error.message };
  }
  samples.push(sample);
}

function stats(rows) {
  const sorted = rows.map(sample => sample.elapsed_ms).sort((a, b) => a - b);
  const percentile = fraction => sorted.length ? sorted[Math.max(0, Math.ceil(sorted.length * fraction) - 1)] : null;
  return {
    requests: rows.length,
    errors: rows.filter(sample => !sample.valid_response).length,
    p50_ms: percentile(0.5), p95_ms: percentile(0.95), max_ms: sorted.at(-1) ?? null,
  };
}

let initialCounts;
try {
  const probe = await request('/settings/security');
  if (probe.status === 401) {
    const login = await request('/login', {
      method: 'POST', authenticated: false,
      body: { username: session.recipient.username, password: session.password },
    });
    assert.equal(login.status, 200, 'Reauthenticate the existing synthetic account');
    assert.equal(login.value.user_id, session.recipient.user_id, 'The synthetic principal must remain unchanged');
    assert.ok(login.value.access_token, 'Login must return its actual token');
    token = login.value.access_token;
    reauthenticated = true;
  } else assert.equal(probe.status, 200, 'Read authenticated synthetic preferences');

  const startJobs = await observe('start');
  const [messages, reports, summary] = await Promise.all([
    request(routes[0].path), request(routes[1].path), request(routes[2].path),
  ]);
  for (const response of [messages, reports, summary]) assert.equal(response.status, 200, 'Initial dataset snapshot must load');
  initialCounts = {
    chat_messages: messages.value.messages.length,
    recipient_reports: reports.value.total_count,
    report_page_rows: reports.value.reports.length,
    dashboard_reports: summary.value.reports,
    active_jobs: startJobs.active_job_count,
  };

  for (let iteration = 0; iteration < iterations; iteration += 1) {
    for (const route of routes) await measure(route, 'sequential', iteration);
  }
  await observe('after sequential / before concurrent');

  const queue = Array.from({ length: iterations }, (_, iteration) => routes.map(route => ({ route, iteration }))).flat();
  let cursor = 0;
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (cursor < queue.length) {
      const task = queue[cursor++];
      await measure(task.route, 'concurrent', task.iteration);
    }
  }));
  await observe('end');
} catch (error) {
  fatalError = error.stack;
}

const summaries = ['sequential', 'concurrent'].map(phase => ({
  phase,
  ...stats(samples.filter(sample => sample.phase === phase)),
  routes: routes.map(route => ({ route: route.name, ...stats(samples.filter(sample => sample.phase === phase && sample.route === route.name)) })),
}));
const expectedRequests = 2 * iterations * routes.length;
const requestsPassed = !fatalError && samples.length === expectedRequests && samples.every(sample => sample.valid_response);
const targetPassed = requestsPassed && summaries.every(summary => summary.p95_ms < targetP95Ms && summary.routes.every(route => route.p95_ms < targetP95Ms));
const modelStageObserved = observations.some(observation => observation.model_stage_running);
const result = {
  date: new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date()),
  mode: 'Real HTTP GET requests against isolated synthetic account; no API/inference replacements',
  origin, iterations_per_route_per_phase: iterations, concurrent_request_limit: concurrency,
  per_request_timeout_ms: timeoutMs, expected_timed_requests: expectedRequests,
  elapsed_seconds: (performance.now() - started) / 1000,
  reauthenticated, initial_counts: initialCounts,
  requests_passed: requestsPassed,
  target: { description: 'Local synthetic-dataset p95 latency below 1000 ms, overall and per route in both phases', p95_ms_strictly_below: targetP95Ms, passed: targetPassed },
  actual_model_stage_observed: modelStageObserved,
  observations, summaries, samples,
  limitations: [
    'This is a bounded local latency sample on the recorded synthetic row counts, not production capacity or a detector-accuracy measurement.',
    'Background receiver jobs are observed only; no analysis, message, report, preference or account mutation is submitted by this harness.',
    'A login POST is used only if the saved synthetic token expired; the session file is not rewritten.',
    'Existing worker persistence and normal backend retention maintenance can occur concurrently with GET traffic.',
    'No browser rendering, process-memory sampling, sustained-load soak, memory-leak proof, CPU profiler or model initialization count is provided.',
    modelStageObserved ? 'A persisted model stage was running during the sampled phases; CPU use and individual inference duration were not profiled.' : 'No running model stage was observed at the phase boundaries; no claim of latency during inference is made.',
  ],
  ...(fatalError ? { error: fatalError } : {}),
};
await mkdir(artifacts, { recursive: true });
await writeFile(resolve(artifacts, 'performance-results.json'), JSON.stringify(result, null, 2));
console.log(JSON.stringify({ requests_passed: requestsPassed, target_passed: targetPassed, timed_requests: samples.length, model_stage_observed: modelStageObserved, initial_counts: initialCounts, summaries, ...(fatalError ? { error: fatalError } : {}) }, null, 2));
if (!requestsPassed || !targetPassed) process.exitCode = 1;
