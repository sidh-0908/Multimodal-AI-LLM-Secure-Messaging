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

const apiSource = (await readFile(new URL('../src/services/api.ts', import.meta.url), 'utf8'))
  .replace('import.meta.env.VITE_API_BASE_URL', "''");
const apiUrl = moduleUrl(apiSource);
const sharedUrl = moduleUrl(await readFile(new URL('../src/services/sharedRequest.ts', import.meta.url), 'utf8'));
let moduleSequence = 0;
async function loadService(name) {
  const source = (await readFile(new URL(`../src/services/${name}.ts`, import.meta.url), 'utf8'))
    .replace("from './api'", `from '${apiUrl}'`)
    .replace("from './sharedRequest'", `from '${sharedUrl}'`);
  return import(`${moduleUrl(source)}#instance-${++moduleSequence}`);
}

const originalFetch = globalThis.fetch;
const originalWindow = globalThis.window;
const originalStorage = globalThis.localStorage;
const store = new Map();
const windowTarget = new EventTarget();
Object.assign(windowTarget, { setTimeout, clearTimeout });
globalThis.window = windowTarget;
globalThis.localStorage = {
  getItem: (key) => store.get(key) ?? null,
  setItem: (key, value) => store.set(key, String(value)),
  removeItem: (key) => store.delete(key),
};
test.after(() => {
  globalThis.fetch = originalFetch;
  globalThis.window = originalWindow;
  globalThis.localStorage = originalStorage;
});

const summary = (reports = 2) => ({
  unknown_senders: 1, threat_reports: 1, threat_messages: 1, high_risk_reports: 1,
  high_risk_messages: 1, reports, unknown_sender_analyses: 2, report_retention_days: 30,
  recent_activity: [{ activity_id: 'report:91', report_id: 91, status: 'completed', occurred_at: '2026-10-23 10:00:00', warnings: [] }],
  active_jobs: [], active_job_count: 0, trend_buckets: [], last_successful_ai_analysis: null,
});
const preferences = {
  ai_protection_enabled: true, unknown_sender_scanning_enabled: true,
  saved_contact_analysis_enabled: false, security_notifications_enabled: true, dark_mode_enabled: true,
  saved_contact_analysis_supported: false, updated_at: null,
};
const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json' },
});

test('application metadata caches authoritative upload limits by account and expires', async () => {
  const information = { application: 'SecureChat AI', project: 'Messaging', version: '1', model: 'local', runtime: 'Ollama', ai_type: 'Local', project_type: 'Research', max_upload_bytes: 4096 };
  let calls = 0;
  const pending = deferred();
  globalThis.fetch = async () => { calls += 1; return calls === 1 ? pending.promise : json({ ...information, max_upload_bytes: calls * 4096 }); };
  store.set('securechat_token', 'upload-owner');
  const { applicationService } = await loadService('applicationService');
  const first = applicationService.getInfo();
  const second = applicationService.getInfo();
  assert.equal(calls, 1);
  pending.resolve(json(information));
  assert.equal((await first).max_upload_bytes, 4096);
  assert.equal((await second).max_upload_bytes, 4096);
  assert.equal((await applicationService.getInfo()).max_upload_bytes, 4096);
  assert.equal(calls, 1);
  store.set('securechat_token', 'other-upload-owner');
  assert.equal((await applicationService.getInfo()).max_upload_bytes, 8192);
  const later = Date.now() + 30_001;
  const clock = test.mock.method(Date, 'now', () => later);
  try { assert.equal((await applicationService.getInfo()).max_upload_bytes, 12288); }
  finally { clock.mock.restore(); }
});

test('unreadable server upload policy fails explicitly instead of inventing a limit', async () => {
  globalThis.fetch = async () => json({ application: 'SecureChat AI', project: 'Messaging', version: '1', model: 'local', runtime: 'Ollama', ai_type: 'Local', project_type: 'Research' });
  const { applicationService } = await loadService('applicationService');
  await assert.rejects(applicationService.getInfo(), /Application information could not be read/);
});

test('attachment preflight respects configured boundaries and preserves unknown formats', async () => {
  const { attachmentValidationError: validate } = await import(moduleUrl(await readFile(new URL('../src/utils/attachmentValidation.ts', import.meta.url), 'utf8')));
  const file = { name: 'sample.unknown', type: 'application/x-unknown', size: 8 };
  assert.equal(validate(file, 8), null);
  assert.match(validate({ ...file, size: 9 }, 8), /8 bytes upload limit/);
  assert.equal(validate({ ...file, type: '', size: 0 }, 8), null);
  assert.match(validate({ ...file, name: 'bad\nname.txt' }, 8), /control characters/);
  assert.match(validate({ ...file, type: 'invalid' }, 8), /file type is invalid/);
  assert.match(validate(file, 0), /server upload limit could not be read/);
});
function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

test('dashboard summary shares requests, briefly caches by session, and forces refresh', async () => {
  store.set('securechat_token', 'session-a');
  const pending = deferred();
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls === 1) return pending.promise;
    return json(summary(calls + 1));
  };
  const { reportService } = await loadService('reportService');
  const first = reportService.getSecurityCenterSummary();
  const second = reportService.getSecurityCenterSummary({ force: true });
  assert.equal(first, second);
  assert.equal(calls, 1);
  pending.resolve(json(summary()));
  assert.equal((await first).reports, 2);
  assert.equal((await reportService.getSecurityCenterSummary()).reports, 2);
  assert.equal(calls, 1);
  assert.equal((await reportService.getSecurityCenterSummary({ force: true })).reports, 3);
  store.set('securechat_token', 'session-b');
  assert.equal((await reportService.getSecurityCenterSummary()).reports, 4);
  assert.equal(calls, 3);
  const later = Date.now() + 30_001;
  const clock = test.mock.method(Date, 'now', () => later);
  try {
    await reportService.getSecurityCenterSummary();
    assert.equal(calls, 4);
  } finally { clock.mock.restore(); }
});

test('cancelling one dashboard consumer preserves the shared request for other consumers', async () => {
  const pending = deferred();
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; return pending.promise; };
  const { reportService } = await loadService('reportService');
  const controller = new AbortController();
  const cancelled = reportService.getSecurityCenterSummary({ signal: controller.signal });
  const live = reportService.getSecurityCenterSummary();
  controller.abort();
  await assert.rejects(cancelled, { name: 'AbortError' });
  pending.resolve(json(summary()));
  assert.equal((await live).reports, 2);
  assert.equal(calls, 1);
  const alreadyCancelled = new AbortController();
  alreadyCancelled.abort();
  await assert.rejects(reportService.getSecurityCenterSummary({ signal: alreadyCancelled.signal }), { name: 'AbortError' });
  assert.equal(calls, 1);
});

test('report changes invalidate summary cache and cannot repopulate it from an older response', async () => {
  let calls = 0;
  let changes = 0;
  const pending = deferred();
  const changed = () => { changes += 1; };
  windowTarget.addEventListener('securechat:reports-changed', changed);
  globalThis.fetch = async (url) => {
    if (url.endsWith('/reports/91')) return json({ deleted_count: 1, message: 'Deleted' });
    calls += 1;
    return calls === 1 ? pending.promise : json(summary(1));
  };
  const { reportService } = await loadService('reportService');
  const stale = reportService.getSecurityCenterSummary();
  await reportService.deleteReport(91);
  assert.equal(changes, 1);
  pending.resolve(json(summary(2)));
  await stale;
  assert.equal((await reportService.getSecurityCenterSummary()).reports, 1);
  assert.equal(calls, 2);
  windowTarget.removeEventListener('securechat:reports-changed', changed);
});

test('invalid summary or saved reports fail visibly instead of fabricating an empty safe result', async () => {
  const { reportService } = await loadService('reportService');
  globalThis.fetch = async () => json({ ...summary(), reports: -1 });
  await assert.rejects(reportService.getSecurityCenterSummary(), /invalid Security Center data/);
  globalThis.fetch = async () => json({ ...summary(), recent_activity: [{ status: 'completed', report_id: null }] });
  await assert.rejects(reportService.getSecurityCenterSummary(), /invalid Security Center data/);
  globalThis.fetch = async () => json({ count: 1, reports: [{ report_id: -2 }] });
  await assert.rejects(reportService.getReports(), /invalid saved reports/);
  globalThis.fetch = async () => json({ detail: 'Session expired' }, 401);
  let unauthorized = 0;
  const expire = () => { unauthorized += 1; };
  windowTarget.addEventListener('securechat:unauthorized', expire);
  await assert.rejects(reportService.getSecurityCenterSummary(), /Session expired/);
  assert.equal(unauthorized, 1);
  windowTarget.removeEventListener('securechat:unauthorized', expire);
});

const savedReport = (reportId = 262) => ({
  report_id: reportId, sender_id: 7, sender_status: 'unknown',
  analysis_date: '2026-10-24', analysis_time: '09:30:00',
  expires_at: '2026-11-23 09:30:00', explanation: 'Saved inspection result',
});
const reportPage = (overrides = {}) => ({
  reports: [savedReport()], count: 123, total_count: 180,
  next_offset: 40, next_cursor: 'saved cursor+/=', numbering_revision: '180:262', ...overrides,
});

test('report pages encode search and cursor safely and preserve server totals and stable report IDs', async () => {
  store.set('securechat_token', 'reports-query-account');
  const requests = [];
  const expected = reportPage({ next_offset: 80 });
  globalThis.fetch = async (url, options) => {
    requests.push({ url: new URL(url), options });
    return json(expected);
  };
  const { reportService } = await loadService('reportService');
  const actual = await reportService.getReportPage({
    search: '  invoice + & # / 文件  ', filter: 'high-risk',
    limit: 40, offset: 40, cursor: 'saved cursor+/=',
  });
  assert.deepEqual(actual, expected);
  assert.equal(actual.reports[0].report_id, 262);
  assert.equal(actual.count, 123);
  assert.equal(actual.total_count, 180);
  assert.equal(actual.numbering_revision, '180:262');
  assert.equal(actual.next_offset, 80);
  assert.equal(actual.next_cursor, 'saved cursor+/=');
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url.pathname, '/reports');
  assert.deepEqual(Object.fromEntries(requests[0].url.searchParams), {
    view: 'summary', limit: '40', offset: '40', filter: 'high-risk',
    search: 'invoice + & # / 文件', cursor: 'saved cursor+/=',
  });
  assert.equal(requests[0].options.method, 'GET');
  assert.equal(requests[0].options.cache, 'no-store');
  assert.equal(requests[0].options.headers.get('Authorization'), 'Bearer reports-query-account');
});

test('report page defaults omit blank searches and preserve an authoritative empty page', async () => {
  const requests = [];
  globalThis.fetch = async (url) => {
    requests.push(new URL(url));
    return json(reportPage({ reports: [], count: 0, total_count: 123, next_offset: null, next_cursor: null }));
  };
  const { reportService } = await loadService('reportService');
  const page = await reportService.getReportPage({ search: '   ' });
  assert.deepEqual(page.reports, []);
  assert.equal(page.count, 0);
  assert.equal(page.total_count, 123);
  assert.equal(page.next_offset, null);
  assert.equal(page.next_cursor, null);
  assert.deepEqual(Object.fromEntries(requests[0].searchParams), {
    view: 'summary', limit: '40', offset: '0', filter: 'all',
  });
});

test('invalid report pagination and duplicate or malformed saved identifiers fail visibly', async () => {
  const { reportService } = await loadService('reportService');
  const invalidPages = [
    { count: 0 }, { count: -1 }, { count: 1.5 }, { count: '123' },
    { total_count: 122 }, { total_count: -1 }, { total_count: 180.5 },
    { next_offset: 40 }, { next_offset: 39 }, { next_offset: 80.5 },
    { next_offset: '80' }, { next_offset: undefined }, { next_cursor: 123 },
    { numbering_revision: 123 }, { numbering_revision: {} }, { numbering_revision: [] }, { numbering_revision: false },
    { reports: [savedReport(262), savedReport(262)] },
    { reports: [savedReport(0)] }, { reports: [savedReport(Number.MAX_SAFE_INTEGER + 1)] },
    { reports: null },
  ];
  for (const invalid of invalidPages) {
    globalThis.fetch = async () => json(reportPage({ next_offset: 80, ...invalid }));
    await assert.rejects(reportService.getReportPage({ offset: 40 }), (error) =>
      error.name === 'ApiError' && error.kind === 'invalid_response', JSON.stringify(invalid));
  }
});

test('exact report detail reads reject invalid routes and mismatched response identities', async () => {
  const requests = [];
  globalThis.fetch = async (url) => {
    requests.push(new URL(url).pathname);
    return json(savedReport(262));
  };
  const { reportService } = await loadService('reportService');
  assert.deepEqual(await reportService.getReport(262), savedReport(262));
  assert.deepEqual(requests, ['/reports/262']);
  for (const id of [0, -1, 2.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '262']) {
    await assert.rejects(reportService.getReport(id), (error) => error.name === 'ApiError' && error.statusCode === 400);
  }
  assert.equal(requests.length, 1, 'invalid identifiers never reach the backend');
  await assert.rejects(reportService.getReport(261), (error) =>
    error.name === 'ApiError' && error.kind === 'invalid_response' && /different report/.test(error.message));
  globalThis.fetch = async () => json({ detail: 'Report expired or unavailable' }, 404);
  await assert.rejects(reportService.getReport(262), /Report expired or unavailable/);
});

test('lightweight report IDs retain backend identities and reject malformed responses', async () => {
  let calls = 0;
  globalThis.fetch = async (url, options) => {
    calls += 1;
    assert.equal(new URL(url).pathname, '/reports/ids');
    assert.equal(options.method, 'GET');
    return json({ report_ids: [262, 91, 7] });
  };
  const { reportService } = await loadService('reportService');
  assert.deepEqual(await reportService.getReportIds(), [{ report_id: 262 }, { report_id: 91 }, { report_id: 7 }]);
  assert.equal(calls, 1);
  for (const value of [undefined, null, '262', [0], [-1], [1.5], ['262'], [262, 262], [Number.MAX_SAFE_INTEGER + 1]]) {
    globalThis.fetch = async () => json({ report_ids: value });
    await assert.rejects(reportService.getReportIds({ force: true }), (error) => error.name === 'ApiError' && error.kind === 'invalid_response');
  }
  globalThis.fetch = async () => json({ report_ids: [] });
  assert.deepEqual(await reportService.getReportIds({ force: true }), []);
});

test('equivalent report pages share pending and fresh snapshots while explicit refresh reads the backend', async () => {
  const pending = deferred();
  const requests = [];
  globalThis.fetch = async (url) => {
    requests.push(url);
    return requests.length === 1 ? pending.promise : json(reportPage({ total_count: 181 }));
  };
  const { reportService } = await loadService('reportService');
  const first = reportService.getReportPage();
  const second = reportService.getReportPage({ limit: 40, offset: 0, filter: 'all', search: '   ' });
  assert.equal(requests.length, 1);
  pending.resolve(json(reportPage()));
  assert.deepEqual(await first, await second);
  assert.equal((await reportService.getReportPage()).total_count, 180);
  assert.equal(requests.length, 1, 'returning to a fresh report page reuses its snapshot');
  assert.equal((await reportService.getReportPage({ force: true })).total_count, 181);
  assert.equal(requests.length, 2, 'manual refresh cannot reuse a settled report snapshot');
});

test('distinct report queries and detail routes never share an unrelated pending read', async () => {
  const pending = [];
  globalThis.fetch = async (url) => {
    const response = deferred();
    pending.push({ url: new URL(url), response });
    return response.promise;
  };
  const { reportService } = await loadService('reportService');
  const reads = [
    reportService.getReportPage(), reportService.getReportPage({ search: 'invoice' }),
    reportService.getReportPage({ filter: 'threats' }), reportService.getReportPage({ offset: 40 }),
    reportService.getReportPage({ cursor: 'next' }), reportService.getReport(262), reportService.getReport(261),
  ];
  assert.equal(pending.length, reads.length);
  for (const entry of pending) entry.response.resolve(json(entry.url.pathname === '/reports'
    ? reportPage({ next_offset: null, next_cursor: null }) : savedReport(Number(entry.url.pathname.split('/').at(-1)))));
  const results = await Promise.all(reads);
  assert.equal(results[5].report_id, 262);
  assert.equal(results[6].report_id, 261);
});

const sharedReportReaders = [
  { name: 'page', read: (service, signal) => service.getReportPage({ signal }), payload: () => reportPage() },
  { name: 'detail', read: (service, signal) => service.getReport(262, { signal }), payload: () => savedReport() },
  { name: 'IDs', read: (service, signal) => service.getReportIds({ signal }), payload: () => ({ report_ids: [262] }) },
  { name: 'legacy list', read: (service, signal) => service.getReports({ signal }), payload: () => ({ reports: [savedReport()], count: 1 }) },
];

test('all report reads preserve a shared request after StrictMode unmount and per-consumer cancellation', async () => {
  for (const reader of sharedReportReaders) {
    const pending = deferred();
    let calls = 0;
    let transportSignal;
    globalThis.fetch = async (_url, options) => {
      calls += 1;
      transportSignal = options.signal;
      return pending.promise;
    };
    const { reportService } = await loadService('reportService');
    const firstController = new AbortController();
    const first = reader.read(reportService, firstController.signal);
    firstController.abort();
    await assert.rejects(first, { name: 'AbortError' }, reader.name);
    const secondController = new AbortController();
    const second = reader.read(reportService, secondController.signal);
    const live = reader.read(reportService);
    secondController.abort();
    await assert.rejects(second, { name: 'AbortError' }, reader.name);
    assert.equal(transportSignal.aborted, false, reader.name);
    assert.equal(calls, 1, reader.name);
    pending.resolve(json(reader.payload()));
    assert.ok(await live, reader.name);
    const alreadyAborted = new AbortController();
    alreadyAborted.abort();
    await assert.rejects(reader.read(reportService, alreadyAborted.signal), { name: 'AbortError' }, reader.name);
    assert.equal(calls, 1, `${reader.name}: an already-aborted subscriber cannot start a backend read`);
  }
});

test('shared report read failures reject each live consumer and permit a fresh retry', async () => {
  for (const reader of sharedReportReaders) {
    const pending = deferred();
    let calls = 0;
    globalThis.fetch = async () => {
      calls += 1;
      return calls === 1 ? pending.promise : json(reader.payload());
    };
    const { reportService } = await loadService('reportService');
    const first = reader.read(reportService);
    const second = reader.read(reportService);
    const rejections = [assert.rejects(first, /Report storage unavailable/), assert.rejects(second, /Report storage unavailable/)];
    pending.resolve(json({ detail: 'Report storage unavailable' }, 503));
    await Promise.all(rejections);
    assert.equal(calls, 1, reader.name);
    assert.ok(await reader.read(reportService), reader.name);
    assert.equal(calls, 2, `${reader.name}: rejected reads cannot poison retries`);
  }
});

test('pending report reads are isolated by account and cannot replace a newer account request', async () => {
  for (const reader of sharedReportReaders) {
    const pending = [];
    globalThis.fetch = async (_url, options) => {
      const response = deferred();
      pending.push({ authorization: options.headers.get('Authorization'), response });
      return response.promise;
    };
    const { reportService } = await loadService('reportService');
    store.set('securechat_token', 'previous-account');
    const stale = reader.read(reportService);
    store.set('securechat_token', 'current-account');
    const current = reader.read(reportService);
    assert.equal(pending.length, 2, reader.name);
    assert.deepEqual(pending.map((entry) => entry.authorization), ['Bearer previous-account', 'Bearer current-account']);
    pending[0].response.resolve(json(reader.payload()));
    await stale;
    const joined = reader.read(reportService);
    assert.equal(pending.length, 2, `${reader.name}: finishing an old account read cannot clear the current request`);
    pending[1].response.resolve(json(reader.payload()));
    assert.deepEqual(await current, await joined);
  }
});

test('successful single and bulk deletion invalidate every pending report read without stale reuse', async () => {
  for (const mutation of ['deleteReport', 'deleteAllReports']) {
    const pending = [];
    const deletes = [];
    globalThis.fetch = async (url, options) => {
      if (options.method === 'DELETE') {
        deletes.push(new URL(url).pathname);
        return json({ deleted_count: 1, message: 'Deleted' });
      }
      const response = deferred();
      pending.push({ url: new URL(url).pathname, response });
      return response.promise;
    };
    const { reportService } = await loadService('reportService');
    const stale = sharedReportReaders.map((reader) => reader.read(reportService));
    assert.equal(pending.length, 4);
    await reportService[mutation](262);
    const fresh = sharedReportReaders.map((reader) => reader.read(reportService));
    assert.equal(pending.length, 8, mutation);
    assert.deepEqual(deletes, [mutation === 'deleteReport' ? '/reports/262' : '/reports']);
    for (let index = 0; index < 4; index += 1) pending[index].response.resolve(json(sharedReportReaders[index].payload()));
    await Promise.all(stale);
    const joined = sharedReportReaders.map((reader) => reader.read(reportService));
    assert.equal(pending.length, 8, `${mutation}: older completions cannot clear the post-mutation reads`);
    for (let index = 0; index < 4; index += 1) pending[index + 4].response.resolve(json(sharedReportReaders[index].payload()));
    assert.deepEqual(await Promise.all(fresh), await Promise.all(joined));
  }
});

test('health consumers share a snapshot and cached request without running inference', async () => {
  let calls = 0;
  const pending = deferred();
  globalThis.fetch = async (url) => {
    assert.ok(url.endsWith('/health'));
    calls += 1;
    return calls === 1 ? pending.promise : json({ status: 'degraded', database: 'connected', ollama_status: 'model_missing', inference_status: 'not_checked' });
  };
  const { healthService } = await loadService('healthService');
  let notifications = 0;
  const unsubscribe = healthService.subscribe(() => { notifications += 1; });
  const first = healthService.checkHealth();
  const second = healthService.checkHealth();
  assert.equal(first, second);
  pending.resolve(json({ status: 'healthy', database: 'connected', ollama_status: 'available', inference_status: 'not_checked' }));
  await first;
  assert.equal(healthService.getSnapshot().isConnected, true);
  assert.equal(healthService.getSnapshot().health.inference_status, 'not_checked');
  await healthService.checkHealth();
  assert.equal(calls, 1);
  await healthService.checkHealth({ force: true });
  assert.equal(healthService.getSnapshot().health.ollama_status, 'model_missing');
  assert.equal(calls, 2);
  assert.ok(notifications >= 4);
  globalThis.fetch = async () => { throw new TypeError('Offline'); };
  await assert.rejects(healthService.checkHealth({ force: true }), /Unable to reach/);
  assert.deepEqual(healthService.getSnapshot(), { isConnected: false, health: null, checking: false });
  globalThis.fetch = async () => json({});
  await assert.rejects(healthService.checkHealth({ force: true }), /invalid health information/);
  assert.equal(healthService.getSnapshot().isConnected, false);
  unsubscribe();
});

test('settings use authenticated API persistence and reject responses violating saved-contact privacy', async () => {
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return json(options.method === 'PATCH' ? { ...preferences, security_notifications_enabled: false } : preferences);
  };
  const { settingsService } = await loadService('settingsService');
  const a = settingsService.getSecurityPreferences();
  const b = settingsService.getSecurityPreferences();
  assert.equal(a, b);
  await a;
  assert.equal(requests.length, 1);
  assert.match(requests[0].options.headers.get('Authorization'), /^Bearer /);
  const saved = await settingsService.saveSecurityPreferences({ security_notifications_enabled: false });
  assert.equal(saved.security_notifications_enabled, false);
  assert.equal(requests[1].options.method, 'PATCH');
  assert.deepEqual(JSON.parse(requests[1].options.body), { security_notifications_enabled: false });
  globalThis.fetch = async () => json({ ...preferences, saved_contact_analysis_enabled: true });
  await assert.rejects(settingsService.getSecurityPreferences(), /invalid protection preferences/);
  globalThis.fetch = async () => json({ detail: 'Could not save preference' }, 503);
  await assert.rejects(settingsService.saveSecurityPreferences({ ai_protection_enabled: false }), /Could not save preference/);
});

test('appearance is an authenticated persisted boolean and malformed theme responses are rejected', async () => {
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return json({ ...preferences, dark_mode_enabled: false });
  };
  const { settingsService } = await loadService('settingsService');
  const saved = await settingsService.saveSecurityPreferences({ dark_mode_enabled: false });
  assert.equal(saved.dark_mode_enabled, false);
  assert.deepEqual(JSON.parse(requests[0].options.body), { dark_mode_enabled: false });
  globalThis.fetch = async () => json({ ...preferences, dark_mode_enabled: 'false' });
  await assert.rejects(settingsService.getSecurityPreferences(), /invalid protection preferences/);
});

test('settings PATCH cancellation aborts the actual request', async () => {
  globalThis.fetch = async (_url, options) => new Promise((_resolve, reject) => {
    options.signal.addEventListener('abort', () => reject(new DOMException('Cancelled', 'AbortError')), { once: true });
  });
  const { settingsService } = await loadService('settingsService');
  const controller = new AbortController();
  const saving = settingsService.saveSecurityPreferences({ dark_mode_enabled: false }, { signal: controller.signal });
  controller.abort();
  await assert.rejects(saving, { name: 'AbortError' });
});

test('contact reads preserve server save times, real account identities, and authenticated ownership', async () => {
  store.set('securechat_token', 'contacts-account');
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url: new URL(url), options });
    return json({ user_id: 1, contacts: [
      { user_id: 9, name: 'Saved Person', username: 'saved-person', saved_at: '2026-10-24 13:00:00' },
      { user_id: 10, name: null, username: 'username-fallback', saved_at: null },
    ] });
  };
  const { contactService } = await loadService('contactService');
  assert.deepEqual(await contactService.getContacts(1), [
    { user_id: 9, name: 'Saved Person', username: 'saved-person', saved_at: '2026-10-24 13:00:00' },
    { user_id: 10, name: 'username-fallback', username: 'username-fallback', saved_at: undefined },
  ]);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url.pathname, '/contacts/1');
  assert.equal(requests[0].options.headers.get('Authorization'), 'Bearer contacts-account');
});

test('leaving one contacts consumer cancels its result while another consumer retains the shared transport', async () => {
  const { contactService } = await loadService('contactService');
  let calls = 0;
  let transportSignal;
  const response = deferred();
  globalThis.fetch = async (_url, options) => {
    calls += 1;
    transportSignal = options.signal;
    return response.promise;
  };
  const controller = new AbortController();
  const pending = contactService.getContacts(1, { signal: controller.signal });
  const live = contactService.getContacts(1);
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  assert.equal(transportSignal.aborted, false);
  assert.equal(calls, 1);
  response.resolve(json({ user_id: 1, contacts: [] }));
  assert.deepEqual(await live, []);
});

test('a stale unauthorized response never expires a newer account session', async () => {
  const { apiRequest, apiBlob } = await import(apiUrl);
  let expirations = 0;
  const onExpired = () => { expirations += 1; };
  windowTarget.addEventListener('securechat:unauthorized', onExpired);
  try {
    for (const request of [() => apiRequest('/settings/security'), () => apiBlob('/files/1/download')]) {
      const pending = deferred();
      store.set('securechat_token', 'old-account');
      globalThis.fetch = async () => pending.promise;
      const stale = request();
      store.set('securechat_token', 'new-account');
      pending.resolve(json({ detail: 'Session expired' }, 401));
      await assert.rejects(stale, /Session expired/);
    }
    assert.equal(expirations, 0);
    globalThis.fetch = async () => json({ detail: 'Session expired' }, 401);
    await assert.rejects(apiRequest('/settings/security'), /Session expired/);
    assert.equal(expirations, 1);
  } finally { windowTarget.removeEventListener('securechat:unauthorized', onExpired); }
});

test('request deadlines cover stalled JSON and download bodies after response headers', async () => {
  const { apiRequest, apiBlob } = await import(apiUrl);
  for (const request of [() => apiRequest('/reports', { timeoutMs: 15 }), () => apiBlob('/attachments/file', { timeoutMs: 15 })]) {
    let signal;
    globalThis.fetch = async (_url, options) => {
      signal = options.signal;
      return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }),
        json: () => new Promise(() => {}), blob: () => new Promise(() => {}) };
    };
    await assert.rejects(request(), error => error.kind === 'timeout');
    assert.equal(signal.aborted, true);
  }
});

test('caller cancellation remains effective while consuming a response body', async () => {
  const { apiRequest } = await import(apiUrl);
  let signal;
  const body = deferred();
  globalThis.fetch = async (_url, options) => {
    signal = options.signal;
    return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: () => body.promise };
  };
  const controller = new AbortController();
  const request = apiRequest('/reports', { signal: controller.signal, timeoutMs: 5_000 });
  await Promise.resolve();
  controller.abort();
  await assert.rejects(request, { name: 'AbortError' });
  assert.equal(signal.aborted, true);
});

test('contact navigation snapshots expire, force refresh, and invalidate after confirmed mutations', async () => {
  store.set('securechat_token', 'contact-cache-owner');
  const requests = [];
  let listed = 7;
  globalThis.fetch = async (url, options) => {
    requests.push({ path: new URL(url).pathname, method: options.method });
    return options.method === 'GET' ? json({ user_id: 1, contacts: [{ user_id: listed, name: 'Person', username: 'person' }] })
      : json({ message: 'Saved' });
  };
  const { contactService } = await loadService('contactService');
  assert.equal((await contactService.getContacts(1))[0].user_id, 7);
  assert.equal(contactService.getCachedContacts(1)[0].user_id, 7);
  listed = 8;
  assert.equal((await contactService.getContacts(1))[0].user_id, 7);
  assert.equal(requests.length, 1);
  assert.equal((await contactService.getContacts(1, { force: true }))[0].user_id, 8);
  await contactService.addContact(1, 9);
  assert.equal(contactService.getCachedContacts(1), undefined);
  listed = 9;
  assert.equal((await contactService.getContacts(1))[0].user_id, 9);
  const later = Date.now() + 30_001;
  const clock = test.mock.method(Date, 'now', () => later);
  try { listed = 10; assert.equal((await contactService.getContacts(1))[0].user_id, 10); }
  finally { clock.mock.restore(); }
  store.set('securechat_token', 'different-contact-owner');
  assert.equal(contactService.getCachedContacts(1), undefined);
  listed = 11;
  assert.equal((await contactService.getContacts(1))[0].user_id, 11);
});

test('bounded account read caches reject obsolete completions and release expired search snapshots', async () => {
  const { AccountReadCache } = await import(sharedUrl);
  store.set('securechat_token', 'bounded-cache-owner');
  const cache = new AccountReadCache(10_000, 2);
  const old = deferred();
  const stale = cache.read('same', () => old.promise);
  cache.invalidate();
  assert.equal(await cache.read('same', async () => 'new'), 'new');
  old.resolve('old');
  await stale;
  assert.equal(cache.peek('same'), 'new');
  await cache.read('second', async () => 2);
  await cache.read('third', async () => 3);
  assert.equal(cache.peek('same'), undefined, 'the oldest retained snapshot is evicted');
  const later = Date.now() + 10_001;
  const clock = test.mock.method(Date, 'now', () => later);
  try { assert.equal(cache.peek('second'), undefined); assert.equal(cache.peek('third'), undefined); }
  finally { clock.mock.restore(); }
});

test('report URL filters use persisted outcomes and high-risk assessments', async () => {
  const urls = new Map();
  async function loadReportModule(path) {
    if (urls.has(path)) return urls.get(path);
    const source = await readFile(new URL(`../src/${path}.ts`, import.meta.url), 'utf8');
    let code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
    for (const match of code.matchAll(/from ['"]@\/([^'"]+)['"]/g)) {
      code = code.replaceAll(match[0], `from '${await loadReportModule(match[1])}'`);
    }
    const url = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
    urls.set(path, url);
    return url;
  }
  const { matchesSecurityReportFilter: matches, parseSecurityReportFilter: parse } = await import(await loadReportModule('utils/reportFilters'));
  assert.equal(parse('threats'), 'threats');
  assert.equal(parse('high-risk'), 'high-risk');
  assert.equal(parse('unknown'), 'all');
  const threat = { threat_category: 'Credential Theft', threat_assessment: { outcome: 'Threat Detected', risk_level: 'High' } };
  assert.equal(matches(threat, 'threats'), true);
  assert.equal(matches(threat, 'high-risk'), true);
  assert.equal(matches({ ...threat, threat_assessment: { outcome: 'Threat Detected', risk_level: 'Medium' } }, 'high-risk'), false);
  assert.equal(matches({ ...threat, threat_assessment: { outcome: 'Unable to Determine', risk_level: 'High' } }, 'threats'), false);
  assert.equal(matches({ threat_category: 'Credential Theft', risk_level: 'High' }, 'threats'), false);
  assert.equal(matches({}, 'all'), true);
});
