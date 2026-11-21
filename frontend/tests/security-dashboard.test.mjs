import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/utils/securityDashboard.ts', import.meta.url), 'utf8');
const code = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
const { getDashboardStages, getDashboardProgress, uniqueWarnings } = await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const stageIds = ['url_detection', 'file_inspection', 'evidence_extraction', 'cross_verification', 'local_llm_analysis', 'consistency_validation', 'report_persistence'];
const job = (status = 'running', states = ['completed', 'completed', 'completed', 'completed', 'running', 'pending', 'pending']) => ({
  status, stages: stageIds.map((id, index) => ({ id, label: id, status: states[index] })),
});

test('idle and queued jobs never claim a percentage or running stage', () => {
  assert.equal(getDashboardProgress(undefined), null);
  assert.equal(getDashboardProgress(job('queued')), null);
  assert.ok(getDashboardStages(undefined).every((stage) => stage.status === 'pending'));
  assert.ok(getDashboardStages(job('queued')).every((stage) => stage.status !== 'running'));
});

test('dashboard maps actual file, evidence, LLM and persistence events to six display groups', () => {
  const stages = getDashboardStages(job());
  assert.deepEqual(stages.map((stage) => stage.status), ['completed', 'completed', 'completed', 'completed', 'running', 'pending']);
  assert.deepEqual(getDashboardProgress(job()), { completed: 4, total: 7, percent: 57 });
});

test('capacity waits stay waiting, and missing events cannot appear complete', () => {
  const waitingJob = job('running', ['completed', 'completed', 'completed', 'completed', 'waiting', 'pending', 'pending']);
  assert.equal(getDashboardStages(waitingJob)[4].status, 'waiting');
  assert.equal(getDashboardProgress(waitingJob), null);
  const missingJob = job();
  missingJob.stages = missingJob.stages.filter((stage) => stage.id !== 'file_inspection');
  assert.equal(getDashboardStages(missingJob)[1].status, 'unavailable');
  assert.equal(getDashboardStages(missingJob)[2].status, 'unavailable');
  assert.equal(getDashboardProgress(missingJob), null);
  assert.equal(getDashboardProgress({ status: 'running', stages: [] }), null);
  assert.equal(getDashboardProgress({ status: 'running', stages: [{ id: 'file_inspection', status: 'unavailable' }] }), null);
});

test('duplicate or unknown backend stage events cannot produce a completion percentage', () => {
  const duplicateJob = job();
  duplicateJob.stages[1] = duplicateJob.stages[0];
  assert.equal(getDashboardProgress(duplicateJob), null);
  const unknownJob = job();
  unknownJob.stages[1] = { ...unknownJob.stages[1], id: 'unknown_stage' };
  assert.equal(getDashboardProgress(unknownJob), null);
});

test('terminal operations cannot animate progress and warnings never count as completed stages', () => {
  for (const status of ['completed', 'partial', 'failed', 'unsupported', 'cancelled', 'timeout', 'deleted']) {
    assert.equal(getDashboardProgress(job(status)), null);
    assert.ok(getDashboardStages(job(status)).every((stage) => !['running', 'waiting'].includes(stage.status)));
  }
  const warningJob = job('running', ['completed', 'warning', 'pending', 'pending', 'pending', 'pending', 'pending']);
  assert.equal(getDashboardStages(warningJob)[1].status, 'warning');
  assert.equal(getDashboardProgress(warningJob).completed, 1);
});

test('repeated warning strings share one explanation symbol', () => {
  assert.deepEqual(uniqueWarnings(['Encrypted content', ' encrypted CONTENT ', null, '', 'Timed out', 'Timed out']), ['Encrypted content', 'Timed out']);
});
