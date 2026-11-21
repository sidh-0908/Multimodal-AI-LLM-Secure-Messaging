import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/utils/messageSynchronization.ts', import.meta.url), 'utf8');
const { createMessageSyncWork, hasMessageSyncWork, takeMessageSyncWork,
  restoreMessageSyncWork, canApplyMessageSnapshot } = await import(
  `data:text/javascript;base64,${Buffer.from(ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText).toString('base64')}`
);

test('successful synchronization consumes one batch and leaves later events for the next batch', () => {
  const pending = createMessageSyncWork();
  assert.equal(hasMessageSyncWork(pending), false);
  Object.assign(pending, { delta: true, jobs: true });
  pending.analysisIds.add(41);
  const first = takeMessageSyncWork(pending);
  assert.equal(hasMessageSyncWork(pending), false);
  assert.deepEqual([...first.analysisIds], [41]);

  pending.analysisIds.add(42);
  pending.recent = true;
  assert.deepEqual([...first.analysisIds], [41], 'New events do not mutate an in-flight batch');
  assert.equal(hasMessageSyncWork(pending), true);
  const second = takeMessageSyncWork(pending);
  assert.deepEqual([...second.analysisIds], [42]);
  assert.equal(second.recent, true);
  assert.equal(second.delta, false, 'Successful work is not repeated');
  assert.equal(hasMessageSyncWork(pending), false);
});

test('retry combines a failed reset with newer message, job and analysis events without duplicates', () => {
  const pending = createMessageSyncWork();
  Object.assign(pending, { recent: true, reset: true });
  pending.analysisIds.add(41);
  const failed = takeMessageSyncWork(pending);

  Object.assign(pending, { delta: true, jobs: true });
  pending.analysisIds.add(41);
  pending.analysisIds.add(42);
  restoreMessageSyncWork(pending, failed);
  restoreMessageSyncWork(pending, failed);
  const retry = takeMessageSyncWork(pending);
  assert.deepEqual({ delta: retry.delta, recent: retry.recent, reset: retry.reset, jobs: retry.jobs },
    { delta: true, recent: true, reset: true, jobs: true });
  assert.deepEqual([...retry.analysisIds].sort((a, b) => a - b), [41, 42]);
  assert.equal(hasMessageSyncWork(pending), false);
  assert.deepEqual([...failed.analysisIds], [41], 'Restoring does not mutate its source batch');
});

test('terminal analysis is reloaded after repeated network failures while the socket stays connected', async () => {
  const pending = createMessageSyncWork();
  pending.analysisIds.add(41);
  pending.jobs = true;
  const messages = new Map([[41, { analysis: null }]]);
  let requests = 0;
  let jobReads = 0;
  const reloadTerminalMessage = async id => {
    requests += 1;
    if (requests <= 2) throw new Error('Temporary network interruption');
    messages.set(id, { analysis: { analysis_id: 901, status: 'completed' } });
  };
  for (let attempt = 0; attempt < 3; attempt += 1) {
    assert.equal(hasMessageSyncWork(pending), true, 'Terminal work must survive without another socket event');
    const batch = takeMessageSyncWork(pending);
    try {
      for (const id of batch.analysisIds) await reloadTerminalMessage(id);
      if (batch.jobs) jobReads += 1;
    } catch {
      restoreMessageSyncWork(pending, batch);
    }
  }
  assert.equal(requests, 3);
  assert.equal(jobReads, 1);
  assert.deepEqual(messages.get(41).analysis, { analysis_id: 901, status: 'completed' });
  assert.equal(hasMessageSyncWork(pending), false);
});

test('an in-flight page cannot restore cleared messages or history cursors in the same conversation', async () => {
  const current = { chatId: 7, version: 3 };
  const captured = { ...current };
  let messages = [{ message_id: 41 }];
  let historyCursor = 41;
  let finish;
  const response = new Promise(resolve => { finish = resolve; });
  const applyResponse = response.then(page => {
    if (!canApplyMessageSnapshot(captured, current)) return;
    messages = page.messages;
    historyCursor = page.cursor;
  });

  current.version += 1;
  messages = [];
  historyCursor = null;
  finish({ messages: [{ message_id: 40 }, { message_id: 41 }], cursor: 40 });
  await applyResponse;
  assert.deepEqual(messages, [], 'A response fetched before clear must not repopulate the timeline');
  assert.equal(historyCursor, null, 'A stale response must not restore an older-page cursor');

  const refreshed = { ...current };
  if (canApplyMessageSnapshot(refreshed, current)) messages = [{ message_id: 42 }];
  assert.deepEqual(messages, [{ message_id: 42 }], 'Messages fetched after clear remain deliverable');
});

test('navigation and cancellation reject responses while a current request remains applicable', () => {
  const captured = { chatId: 7, version: 3 };
  assert.equal(canApplyMessageSnapshot(captured, { chatId: 8, version: 3 }), false);
  assert.equal(canApplyMessageSnapshot(captured, { chatId: null, version: 3 }), false);
  assert.equal(canApplyMessageSnapshot(captured, { chatId: 7, version: 4 }), false);
  assert.equal(canApplyMessageSnapshot(captured, { chatId: 7, version: 3 }, true), false);
  assert.equal(canApplyMessageSnapshot(captured, { chatId: 7, version: 3 }), true);
});
