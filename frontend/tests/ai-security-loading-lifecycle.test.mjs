import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { posix } from 'node:path';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { Router } from 'react-router-dom';
import ts from 'typescript';

// Load the actual message component and its dependencies without a browser or a
// second bundler, using the same TypeScript compiler as the application.
const modules = new Map();
async function moduleUrl(path) {
  if (modules.has(path)) return modules.get(path);
  const source = await readFile(new URL(`../src/${path}.ts`, import.meta.url), 'utf8')
    .catch((error) => {
      if (error.code !== 'ENOENT') throw error;
      return readFile(new URL(`../src/${path}.tsx`, import.meta.url), 'utf8');
    });
  let output = ts.transpileModule(source, {
    compilerOptions: { jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText.replace(/import ['"][^'"]+\.css['"];?/g, '')
    .replace('import.meta.env.VITE_API_BASE_URL', "''");
  for (const match of output.matchAll(/from ['"]([^'"]+)['"]/g)) {
    const resolved = match[1].startsWith('@/')
      ? await moduleUrl(match[1].slice(2))
      : match[1].startsWith('.')
        ? await moduleUrl(posix.join(posix.dirname(path), match[1]))
        : import.meta.resolve(match[1]);
    output = output.replaceAll(match[0], `from '${resolved}'`);
  }
  const url = `data:text/javascript;base64,${Buffer.from(output).toString('base64')}`;
  modules.set(path, url);
  return url;
}

const { default: MessageBubble } = await import(await moduleUrl('components/chat/MessageBubble'));
const { default: SecurityResultCard } = await import(await moduleUrl('components/chat/SecurityResultCard'));
const { default: AISecurityLoading } = await import(await moduleUrl('components/chat/AISecurityLoading'));
const navigator = { createHref: (location) => typeof location === 'string' ? location : location.pathname,
  push() {}, replace() {}, go() {} };
const render = (element) => renderToStaticMarkup(React.createElement(Router,
  { location: '/', navigator, static: true }, element));
const message = (extra = {}) => ({ message_id: 41, message_number: 8, chat_id: 7,
  sender_id: 2, sender_status: 'unknown_sender', message_text: 'Please review this message.', ...extra });
const job = (extra = {}) => ({ job_id: 'job-41', message_id: 41, message_number: 8,
  status: 'running', current_stage_id: 'local_llm_analysis',
  current_stage: 'Running local LLM analysis (qwen3:4b)', completed_stages: 4,
  total_stages: 7, progress_percent: 57, error: null,
  stages: [
    ['url_detection', 'Checking message URLs', 'completed'],
    ['file_inspection', 'Identifying file type and extracting text safely', 'completed'],
    ['evidence_extraction', 'Extracting security evidence', 'completed'],
    ['cross_verification', 'Cross-checking evidence', 'completed'],
    ['local_llm_analysis', 'Running local LLM analysis (qwen3:4b)', 'running'],
    ['consistency_validation', 'Validating the analysis', 'pending'],
    ['report_persistence', 'Saving security report', 'pending'],
  ].map(([id, label, status]) => ({ id, label, status })), ...extra });
const analysis = { analysis_id: 91, report_id: 12, processing_status: 'completed',
  analysis_status: 'completed', explanation: 'No confirmed threat indicators.',
  threat_assessment: { outcome: 'No Threat Detected', risk_level: 'Low', recommended_action: 'May Open' } };
const props = (extra = {}) => ({ message: message(), isOwn: false, isUnknownSender: true,
  onShowAnalysisDetails() {}, ...extra });
const renderMessage = (extra = {}) => render(React.createElement(MessageBubble, props(extra)));
const loadingLabel = /aria-label="AI Security Analysis(?: for message \d+)?"/;
const resultLabel = /aria-label="AI security analysis result"/;

test('text, URL, image, and supported document use their own confirmed running backend job', () => {
  const cases = [
    message(),
    message({ message_text: 'https://example.com/review' }),
    message({ attachment: { file_type: 'image/png', file_name: 'review.png', attachment_path: '/uploads/review.png' } }),
    message({ attachment: { file_type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      file_name: 'review.docx', attachment_path: '/uploads/review.docx' } }),
  ];
  for (const currentMessage of cases) {
    const markup = renderMessage({ message: currentMessage, analysisJob: job() });
    assert.match(markup, loadingLabel);
    assert.match(markup, /Message #8/);
    assert.match(markup, /has-running-analysis/);
    assert.ok(markup.indexOf('class="chat-analysis-loading-slot"') > markup.indexOf('class="message-bubble '),
      'The loading slot follows its incoming message in normal document order');
    assert.match(markup, /<\/div><\/div><div class="chat-analysis-loading-slot">/,
      'The dashboard occupies its own full-width sibling after the message group');
    assert.doesNotMatch(markup, resultLabel);
  }
});

test('normal, saved-contact and outgoing messages never show the loading dashboard', () => {
  const cases = [
    { isUnknownSender: false, message: message({ sender_status: 'saved_contact' }) },
    { isUnknownSender: false },
    { isOwn: true },
    { message: message({ is_own: true }) },
    // Defend against inconsistent caller hints as well as the normal chat map.
    { message: message({ sender_status: 'saved_contact' }) },
  ];
  for (const current of cases) {
    assert.doesNotMatch(renderMessage({ ...current, analysisJob: job() }), loadingLabel);
  }
  assert.doesNotMatch(renderMessage(), loadingLabel);
});

test('a queued job and an unconfirmed retry show honest text without a running animation or result card', () => {
  const queued = renderMessage({ analysisJob: job({ status: 'queued' }) });
  assert.match(queued, /Analysis queued/);
  assert.match(queued, /Waiting for an analysis worker/);
  assert.doesNotMatch(queued, loadingLabel);
  assert.doesNotMatch(queued, resultLabel);
  const requesting = renderMessage({ retryingAnalysis: true });
  assert.match(requesting, /Requesting security analysis/);
  assert.doesNotMatch(requesting, loadingLabel);
  assert.doesNotMatch(requesting, resultLabel);
});

test('completion replaces loading with the same existing result card markup and report link', () => {
  const savedMessage = message({ analysis });
  assert.match(renderMessage({ message: savedMessage, analysisJob: job() }), loadingLabel);
  const completedJob = job({ status: 'completed', current_stage_id: null, current_stage: null });
  const completed = renderMessage({ message: savedMessage, analysisJob: completedJob });
  assert.doesNotMatch(completed, loadingLabel);
  assert.doesNotMatch(completed, /chat-analysis-loading-slot|has-running-analysis/);
  assert.match(completed, resultLabel);
  assert.match(completed, /href="\/reports\/12"/);
  // React useId depends on tree position. Compare the actual completed card
  // subtree after normalizing only those generated accessibility IDs.
  const normalizeIds = (markup) => markup.replace(/:R[a-z0-9]+:/gi, ':generated-id:');
  const existingCard = render(React.createElement(SecurityResultCard,
    { analysis, job: completedJob, onShowDetails() {}, retrying: false }));
  assert.ok(normalizeIds(completed).includes(normalizeIds(existingCard)));
});

test('failed, timed-out and cancelled jobs stop loading and retain existing failure presentation', () => {
  for (const status of ['failed', 'timeout', 'cancelled', 'deleted']) {
    const markup = renderMessage({ analysisJob: job({ status, error: 'The model could not complete this inspection.' }) });
    assert.doesNotMatch(markup, loadingLabel);
    assert.match(markup, resultLabel);
    assert.doesNotMatch(markup, /aria-busy="true"/);
    assert.match(markup, /ANALYSIS FAILED|ANALYSIS CANCELLED|UNAVAILABLE/);
  }
});

test('two close messages keep separate running and terminal states; unrelated jobs are ignored', () => {
  const first = renderMessage({ analysisJob: job() });
  const second = renderMessage({ message: message({ message_id: 42, message_number: 9, analysis }),
    analysisJob: job({ job_id: 'job-42', message_id: 42, message_number: 9, status: 'completed' }) });
  assert.match(first, loadingLabel);
  assert.match(first, /Message #8/);
  assert.doesNotMatch(first, resultLabel);
  assert.doesNotMatch(second, loadingLabel);
  assert.match(second, resultLabel);
  const unrelated = renderMessage({ analysisJob: job({ message_id: 42 }) });
  assert.doesNotMatch(unrelated, loadingLabel);
  assert.doesNotMatch(unrelated, resultLabel);
});

test('reopening a completed message renders its stored result with or without historical job state', () => {
  for (const analysisJob of [undefined, job({ status: 'completed' })]) {
    const markup = renderMessage({ message: message({ analysis }), analysisJob });
    assert.doesNotMatch(markup, loadingLabel);
    assert.match(markup, resultLabel);
    assert.match(markup, /ANALYSIS COMPLETE/);
    assert.doesNotMatch(markup, /aria-busy="true"/);
  }
});

test('the dashboard derives 57 percent from four completed backend stages, ignoring conflicting aggregate progress', () => {
  const markup = render(React.createElement(AISecurityLoading,
    { progress: null, job: job({ progress_percent: 97, completed_stages: 6 }) }));
  assert.match(markup, /aria-valuenow="57"/);
  assert.match(markup, /style="width:57%"/);
  assert.match(markup, /4 of 7 stages completed/);
  assert.equal((markup.match(/class="ais-loading-stage is-completed"/g) ?? []).length, 4);
  assert.equal((markup.match(/class="ais-loading-stage is-running"/g) ?? []).length, 1);
  assert.doesNotMatch(markup, /aria-valuenow="97"/);
});

test('missing backend stage data stays indeterminate and never invents completed work', () => {
  const markup = render(React.createElement(AISecurityLoading,
    { progress: null, job: job({ stages: [], progress_percent: 88 }) }));
  assert.match(markup, /role="progressbar"/);
  assert.doesNotMatch(markup, /aria-valuenow=/);
  assert.match(markup, /Stage progress is unavailable/);
  assert.equal((markup.match(/class="ais-loading-stage is-unavailable"/g) ?? []).length, 7);
  assert.doesNotMatch(markup, /class="ais-loading-stage is-completed"/);
});

test('custom local model names and backend waiting states are shown without claiming active model execution', () => {
  const currentJob = job();
  currentJob.stages[4] = { ...currentJob.stages[4], label: 'Running local LLM analysis (llama3.2:3b)',
    status: 'waiting', detail: 'Waiting for available local model capacity' };
  const markup = render(React.createElement(AISecurityLoading, { progress: null, job: currentJob }));
  assert.match(markup, /Running local LLM analysis \(llama3\.2:3b\)/);
  assert.match(markup, /Waiting for available local model capacity/);
  assert.match(markup, /ais-loading-status[^>]*>.*?Waiting<\/span>/);
  assert.match(markup, /Stage 5, Running local LLM analysis \(llama3\.2:3b\): Waiting/);
  assert.doesNotMatch(markup, /qwen3:4b/);
  assert.doesNotMatch(markup, /class="ais-loading-stage is-running"/);
  assert.match(markup, /aria-valuenow="57"/);
});

test('skipped stages retain their actual label and do not count as completed', () => {
  const currentJob = job();
  currentJob.stages[1] = { ...currentJob.stages[1], status: 'skipped', detail: 'No file attached' };
  const markup = render(React.createElement(AISecurityLoading, { progress: null, job: currentJob }));
  assert.match(markup, /Stage 2, Identifying file type and extracting text safely: Skipped/);
  assert.equal((markup.match(/class="ais-loading-stage is-completed"/g) ?? []).length, 3);
  assert.match(markup, /3 of 7 stages completed/);
  assert.match(markup, /aria-valuenow="43"/);
});

test('the loading component itself rejects absent, queued and every terminal backend job', () => {
  assert.equal(render(React.createElement(AISecurityLoading, { progress: null })), '');
  for (const status of ['queued', 'completed', 'partial', 'unsupported', 'timeout', 'failed', 'cancelled', 'deleted']) {
    assert.equal(render(React.createElement(AISecurityLoading, { progress: null, job: job({ status }) })), '');
  }
});
