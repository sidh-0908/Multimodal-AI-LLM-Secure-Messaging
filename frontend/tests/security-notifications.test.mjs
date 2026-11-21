import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/utils/securityNotifications.ts', import.meta.url), 'utf8');
const code = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
const { newReportIds, readReportCursor, writeReportCursor } = await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const componentSource = await readFile(new URL('../src/components/SecurityReportNotifications.tsx', import.meta.url), 'utf8');
let componentSequence = 0;
const flush = async () => { await new Promise((done) => setImmediate(done)); };

async function subscription(t, options = {}) {
  const originals = new Map(['window', 'document', 'navigator', 'localStorage', '__securityNotificationHarness']
    .map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  const storage = new Map();
  const timers = new Map();
  let timerId = 0;
  let cleanup;
  let effect;
  let refIndex = 0;
  const refs = [];
  const browserWindow = Object.assign(new EventTarget(), {
    setTimeout: (callback, delay) => { const id = ++timerId; timers.set(id, { callback, delay }); return id; },
    clearTimeout: (id) => timers.delete(id),
  });
  const document = Object.assign(new EventTarget(), { visibilityState: 'visible' });
  const state = {
    auth: { user: { user_id: 1 }, token: 'account-1' },
    preferences: { settings: { notifications: true }, loading: false, saving: false, error: '' },
    connected: options.connected ?? false,
    reports: options.reports ?? [{ report_id: 10 }],
    summary: options.summary ?? { recent_activity: [{ report_id: 10 }], active_job_count: 0 },
    requests: [], toasts: [],
    render: () => {
      cleanup?.();
      refIndex = 0;
      Component();
      cleanup = effect();
    },
    changed: () => browserWindow.dispatchEvent(new Event('securechat:reports-changed')),
    tick: async () => {
      assert.equal(timers.size, 1, 'exactly one bounded subscription timer');
      const [id, timer] = [...timers][0];
      timers.delete(id);
      timer.callback();
      await flush();
    },
    timers,
  };
  const harness = {
    useEffect: (callback) => { effect = callback; },
    useRef: (value) => refs[refIndex++] ?? (refs[refIndex - 1] = { current: value }),
    useAuth: () => state.auth,
    useSettings: () => state.preferences,
    useToast: () => ({ addToast: (_type, message) => state.toasts.push(message) }),
    realtimeService: { isConnected: () => state.connected },
    reportService: {
      getReportIds: async (request) => {
        state.requests.push({ kind: 'reports', token: state.auth.token, ...request });
        return options.getReports ? options.getReports(request, state) : structuredClone(state.reports);
      },
      getSecurityCenterSummary: async (request) => {
        state.requests.push({ kind: 'summary', token: state.auth.token, ...request });
        return structuredClone(state.summary);
      },
    },
    newReportIds, readReportCursor, writeReportCursor,
  };
  for (const [key, value] of Object.entries({
    window: browserWindow, document,
    navigator: { locks: { request: async (_name, callback) => callback() } },
    localStorage: { getItem: (key) => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) },
    __securityNotificationHarness: harness,
  })) Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  t.after(() => {
    cleanup?.();
    for (const [key, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  });
  const componentCode = ts.transpileModule(`
    const { useEffect, useRef, useAuth, useSettings, useToast, reportService, realtimeService, newReportIds, readReportCursor, writeReportCursor } = globalThis.__securityNotificationHarness;
    ${componentSource.replace(/^import .* from .+;\r?$/gm, '')}
  `, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
  const { default: Component } = await import(`data:text/javascript;base64,${Buffer.from(componentCode).toString('base64')}#instance-${++componentSequence}`);
  state.render();
  await flush();
  return state;
}

test('alerts count unique persisted IDs rather than repeated records or job events', () => {
  const records = [{ report_id: 14 }, { report_id: 12 }, { report_id: null }, { report_id: 14 }, { report_id: 9 }, { report_id: -1 }, { report_id: '15' }, { report_id: 16.5 }];
  assert.deepEqual(newReportIds(records, 10), [12, 14]);
  assert.deepEqual(newReportIds(records, 14), []);
});

test('removed or reordered reports never create a new alert', () => {
  assert.deepEqual(newReportIds([{ report_id: 7 }, { report_id: 4 }], 8), []);
  assert.deepEqual(newReportIds([], 8), []);
});

test('notification cursors are scoped to the account and survive blocked browser storage', () => {
  const original = globalThis.localStorage;
  const values = new Map();
  try {
    globalThis.localStorage = { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => values.set(key, value) };
    writeReportCursor(1, 42);
    assert.equal(readReportCursor(1), 42);
    assert.equal(readReportCursor(2), 0);
    globalThis.localStorage = { getItem: () => { throw new Error('Storage blocked'); }, setItem: () => { throw new Error('Storage blocked'); } };
    assert.equal(readReportCursor(1), 0);
    assert.doesNotThrow(() => writeReportCursor(1, 43));
  } finally { globalThis.localStorage = original; }
});

test('subscription announces every report in a burst larger than the dashboard activity limit', async (t) => {
  const state = await subscription(t);
  assert.deepEqual(state.toasts, []);
  assert.equal(readReportCursor(1), 10);
  state.reports.push(...Array.from({ length: 8 }, (_, index) => ({ report_id: 11 + index })));
  state.summary.recent_activity = state.reports.slice(-5).reverse();
  state.changed();
  await flush();
  assert.deepEqual(state.toasts, ['8 new security reports ready. Open Reports to review the saved result.']);
  assert.equal(readReportCursor(1), 18);
  assert.equal(state.requests.filter((request) => request.kind === 'reports').length, 2);
  state.changed();
  await flush();
  assert.equal(state.toasts.length, 1, 'repeated snapshots cannot replay the burst');
});

test('refreshed older activity cannot hide newly persisted report IDs or produce repeat alerts', async (t) => {
  const oldReports = Array.from({ length: 5 }, (_, index) => ({ report_id: index + 1 }));
  const state = await subscription(t, { reports: [...oldReports, { report_id: 20 }] });
  // These existing reports were refreshed most recently and occupy the entire dashboard feed.
  state.summary.recent_activity = oldReports.slice().reverse();
  state.reports = [...oldReports, { report_id: 22 }, { report_id: 21 }, { report_id: 20 }];
  state.changed();
  await flush();
  assert.deepEqual(state.toasts, ['2 new security reports ready. Open Reports to review the saved result.']);
  assert.equal(readReportCursor(1), 22);
  state.reports.reverse();
  await state.tick();
  assert.equal(state.toasts.length, 1, 'updated timestamps and ordering do not make old reports new');
});

test('disabling stops requests and re-enabling baselines reports saved while alerts were off', async (t) => {
  const state = await subscription(t);
  state.preferences.settings.notifications = false;
  state.render();
  const requestsBefore = state.requests.length;
  state.reports.push({ report_id: 11 });
  state.changed();
  await flush();
  assert.equal(state.requests.length, requestsBefore);
  assert.equal(state.timers.size, 0);
  assert.deepEqual(state.toasts, []);
  state.preferences.settings.notifications = true;
  state.render();
  await flush();
  assert.equal(readReportCursor(1), 11);
  assert.deepEqual(state.toasts, []);
  state.reports.push({ report_id: 12 });
  state.changed();
  await flush();
  assert.deepEqual(state.toasts, ['1 new security report ready. Open Reports to review the saved result.']);
});

test('late reports from a previous account cannot update the current account cursor or show alerts', async (t) => {
  let resolveOld;
  const old = new Promise((resolve) => { resolveOld = resolve; });
  const state = await subscription(t, {
    getReports: (_request, current) => current.auth.token === 'account-1' ? old : [{ report_id: 200 }],
  });
  const oldRequest = state.requests.find((request) => request.kind === 'reports');
  state.auth = { user: { user_id: 2 }, token: 'account-2' };
  state.render();
  await flush();
  assert.equal(oldRequest.signal.aborted, true);
  assert.equal(readReportCursor(2), 200);
  resolveOld([{ report_id: 999 }]);
  await flush();
  assert.equal(readReportCursor(1), 0);
  assert.equal(readReportCursor(2), 200);
  assert.deepEqual(state.toasts, []);
});

test('a failed complete report read never advances the cursor and retries with a bounded delay', async (t) => {
  let fail = false;
  const state = await subscription(t, {
    getReports: (_request, current) => {
      if (fail) throw new Error('Temporary report read failure');
      return structuredClone(current.reports);
    },
  });
  fail = true;
  state.reports.push({ report_id: 11 });
  state.changed();
  await flush();
  assert.equal(readReportCursor(1), 10);
  assert.deepEqual(state.toasts, []);
  assert.equal([...state.timers.values()][0].delay, 15_000);
  fail = false;
  await state.tick();
  assert.equal(readReportCursor(1), 11);
  assert.equal(state.toasts.length, 1);
  assert.equal([...state.timers.values()][0].delay, 30_000);
});

test('connected report alerts use committed changes and slow reconciliation without dashboard queries', async (t) => {
  const state = await subscription(t, { connected: true });
  assert.equal([...state.timers.values()][0].delay, 120_000);
  assert.equal(state.requests.filter(request => request.kind === 'summary').length, 0);
  state.reports.push({ report_id: 11 });
  state.changed();
  await flush();
  assert.equal(readReportCursor(1), 11);
  assert.equal(state.toasts.length, 1);
  assert.equal(state.requests.filter(request => request.kind === 'summary').length, 0);
  assert.equal(state.requests.filter(request => request.kind === 'reports').length, 2);
});

test('contact trust events expire contacts and security reports when report notifications are unmounted', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const originals = new Map(['localStorage', '__sectionDataSyncHarness']
    .map(key => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  let activeToken = 'account-1';
  let onEvent;
  let cleanup;
  let subscribed = false;
  const invalidations = { contacts: 0, reports: 0 };
  const harness = {
    useEffect: callback => { cleanup = callback(); },
    useAuth: () => ({ token: 'account-1' }),
    realtimeService: { subscribe: listener => {
      onEvent = listener;
      subscribed = true;
      return () => { subscribed = false; };
    } },
    contactService: { invalidateContacts: () => { invalidations.contacts += 1; } },
    reportService: { invalidateSecurityCenterSummary: () => { invalidations.reports += 1; } },
  };
  for (const [key, value] of Object.entries({
    localStorage: { getItem: key => key === 'securechat_token' ? activeToken : null },
    __sectionDataSyncHarness: harness,
  })) Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  t.after(() => {
    cleanup?.();
    for (const [key, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  });
  const sectionSource = await readFile(new URL('../src/components/SectionDataSync.tsx', import.meta.url), 'utf8');
  const sectionCode = ts.transpileModule(`
    const { useEffect, useAuth, realtimeService, contactService, reportService } = globalThis.__sectionDataSyncHarness;
    ${sectionSource.replace(/^import .* from .+;\r?$/gm, '')}
  `, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
  const { default: SectionDataSync } = await import(`data:text/javascript;base64,${Buffer.from(sectionCode).toString('base64')}`);
  assert.equal(SectionDataSync(), null);
  assert.equal(subscribed, true);

  onEvent({ type: 'ready' });
  onEvent({ type: 'chat.changed', chat_id: 7 });
  t.mock.timers.tick(80);
  assert.deepEqual(invalidations, { contacts: 0, reports: 0 }, 'Ordinary chat changes do not expire unrelated sections');

  onEvent({ type: 'chat.changed', chat_id: 7, contact_user_id: 2 });
  onEvent({ type: 'chat.changed', chat_id: 7, contact_user_id: 2 });
  t.mock.timers.tick(79);
  assert.deepEqual(invalidations, { contacts: 0, reports: 0 });
  t.mock.timers.tick(1);
  assert.deepEqual(invalidations, { contacts: 1, reports: 1 }, 'A trust change expires both section snapshots without mounting optional alerts');

  onEvent({ type: 'chat.changed', chat_id: 7, contact_user_id: 2 });
  activeToken = 'account-2';
  t.mock.timers.tick(80);
  assert.deepEqual(invalidations, { contacts: 1, reports: 1 }, 'An old account cannot expire current snapshots');
  cleanup();
  assert.equal(subscribed, false);
});
