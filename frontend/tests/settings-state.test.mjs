import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const source = await readFile(new URL('../src/utils/settingsState.ts', import.meta.url), 'utf8');
const code = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } }).outputText;
const { SettingsState } = await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
const preferences = {
  ai_protection_enabled: true, unknown_sender_scanning_enabled: true,
  saved_contact_analysis_enabled: false, security_notifications_enabled: true,
  dark_mode_enabled: true, saved_contact_analysis_supported: false, updated_at: null,
};
function deferred() {
  let resolve, reject;
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}
const flush = () => new Promise((done) => setImmediate(done));
async function loaded(client = {}) {
  const state = new SettingsState({
    getSecurityPreferences: async () => preferences,
    saveSecurityPreferences: async (update) => ({ ...preferences, ...update }),
    ...client,
  });
  state.connect('account-a');
  await flush();
  assert.equal(state.getSnapshot().loading, false);
  return state;
}

test('loading reads the account once and all persisted preferences including theme map to UI state', async () => {
  let reads = 0;
  const state = await loaded({ getSecurityPreferences: async () => {
    reads += 1;
    return { ...preferences, dark_mode_enabled: false, security_notifications_enabled: false };
  } });
  assert.equal(state.getSnapshot().settings.darkMode, false);
  assert.equal(state.getSnapshot().hasConfirmedSettings, true);
  assert.equal(state.getSnapshot().settings.notifications, false);
  assert.equal(state.getSnapshot().settings.savedContactAnalysis, false);
  await flush();
  assert.equal(reads, 1);
  state.disconnect();
});

test('updates immediately change the relevant preference and retain the server-confirmed result', async () => {
  const pending = deferred();
  let body;
  const state = await loaded({ saveSecurityPreferences: async (update) => { body = update; return pending.promise; } });
  const saving = state.update({ darkMode: false });
  assert.equal(state.getSnapshot().settings.darkMode, false);
  assert.equal(state.getSnapshot().settings.aiSecurityProtection, true);
  assert.equal(state.getSnapshot().saving, true);
  assert.deepEqual(body, { dark_mode_enabled: false });
  pending.resolve({ ...preferences, dark_mode_enabled: false });
  await saving;
  assert.equal(state.getSnapshot().saving, false);
  assert.equal(state.getSnapshot().settings.darkMode, false);
  assert.equal(state.getSnapshot().error, '');
});

test('failed saves restore the exact previous persisted state and permit a real retry', async () => {
  const pending = deferred();
  let fail = true;
  const state = await loaded({ saveSecurityPreferences: async (update) => fail ? pending.promise : ({ ...preferences, ...update }) });
  const previous = state.getSnapshot().settings;
  const saving = state.update({ aiSecurityProtection: false, notifications: false });
  assert.equal(state.getSnapshot().settings.aiSecurityProtection, false);
  pending.reject(new Error('Server disconnected'));
  await assert.rejects(saving, /Server disconnected/);
  assert.equal(state.getSnapshot().settings, previous);
  assert.equal(state.getSnapshot().saving, false);
  assert.equal(state.getSnapshot().error, 'Server disconnected');
  fail = false;
  await state.update({ notifications: false });
  assert.equal(state.getSnapshot().settings.notifications, false);
  assert.equal(state.getSnapshot().error, '');
});

test('rapid concurrent writes are rejected and reload never overwrites an optimistic save', async () => {
  const pending = deferred();
  let reads = 0;
  const state = await loaded({
    getSecurityPreferences: async () => { reads += 1; return preferences; },
    saveSecurityPreferences: async () => pending.promise,
  });
  const saving = state.update({ unknownSenderScanning: false });
  await assert.rejects(state.update({ darkMode: false }), /still being saved/);
  await state.reload();
  assert.equal(reads, 1);
  assert.equal(state.getSnapshot().settings.unknownSenderScanning, false);
  pending.resolve({ ...preferences, unknown_sender_scanning_enabled: false });
  await saving;
});

test('account switches abort requests and ignore stale loads even if a transport ignores abort', async () => {
  const old = deferred();
  const fresh = deferred();
  const signals = [];
  const state = new SettingsState({
    getSecurityPreferences: ({ signal }) => { signals.push(signal); return signals.length === 1 ? old.promise : fresh.promise; },
    saveSecurityPreferences: async () => preferences,
  });
  state.connect('account-a');
  state.connect('account-b');
  assert.equal(state.getSnapshot().hasConfirmedSettings, false);
  assert.equal(signals[0].aborted, true);
  fresh.resolve({ ...preferences, dark_mode_enabled: false });
  await flush();
  old.resolve({ ...preferences, ai_protection_enabled: false });
  await flush();
  assert.equal(state.getSnapshot().settings.aiSecurityProtection, true);
  assert.equal(state.getSnapshot().settings.darkMode, false);
  assert.equal(state.session, 'account-b');
});

test('a late save cannot update or roll back the next account', async () => {
  for (const succeeds of [true, false]) {
    const pending = deferred();
    let saveSignal;
    const state = await loaded({ saveSecurityPreferences: (_update, { signal }) => { saveSignal = signal; return pending.promise; } });
    const saving = state.update({ darkMode: false });
    state.connect('account-b');
    await flush();
    assert.equal(saveSignal.aborted, true);
    if (succeeds) pending.resolve({ ...preferences, dark_mode_enabled: false });
    else pending.reject(new Error('Old account error'));
    await assert.rejects(saving, { name: 'AbortError' });
    assert.equal(state.getSnapshot().settings.darkMode, true);
    assert.equal(state.getSnapshot().saving, false);
    assert.equal(state.getSnapshot().error, '');
  }
});

test('unsupported saved-contact analysis cannot be enabled or sent to the backend', async () => {
  let writes = 0;
  const state = await loaded({ saveSecurityPreferences: async () => { writes += 1; return preferences; } });
  await assert.rejects(state.update({ savedContactAnalysis: true }), /privacy policy/);
  assert.equal(writes, 0);
  assert.equal(state.getSnapshot().settings.savedContactAnalysis, false);
});

test('failed loading blocks writes; explicit retry and StrictMode reconnect recover normally', async () => {
  let fails = true;
  const state = new SettingsState({
    getSecurityPreferences: async () => { if (fails) throw new Error('Offline'); return preferences; },
    saveSecurityPreferences: async () => preferences,
  });
  state.connect('account-a');
  await flush();
  assert.equal(state.getSnapshot().error, 'Offline');
  assert.equal(state.getSnapshot().loading, false);
  assert.equal(state.getSnapshot().hasConfirmedSettings, false);
  await assert.rejects(state.update({ notifications: false }), /Load your account/);
  fails = false;
  state.disconnect();
  state.connect('account-a');
  await flush();
  assert.equal(state.getSnapshot().error, '');
  assert.equal(state.getSnapshot().hasConfirmedSettings, true);
  await state.update({ notifications: true });
  state.reset();
  assert.equal(state.getSnapshot().settings.darkMode, true);
  assert.equal(state.getSnapshot().loading, false);
  assert.equal(state.getSnapshot().hasConfirmedSettings, false);
  await assert.rejects(state.update({ darkMode: false }), /Load your account/);
});

test('a failed refresh retains confirmed account values without turning defaults into saved state', async () => {
  let fails = false;
  const state = await loaded({ getSecurityPreferences: async () => {
    if (fails) throw new Error('Offline');
    return { ...preferences, ai_protection_enabled: false, security_notifications_enabled: false };
  } });
  const confirmed = state.getSnapshot().settings;
  fails = true;
  await state.reload();
  assert.equal(state.getSnapshot().hasConfirmedSettings, true);
  assert.equal(state.getSnapshot().settings, confirmed);
  assert.equal(state.getSnapshot().settings.aiSecurityProtection, false);
  assert.equal(state.getSnapshot().error, 'Offline');
  state.connect('account-b');
  await flush();
  assert.equal(state.getSnapshot().hasConfirmedSettings, false);
  assert.equal(state.getSnapshot().error, 'Offline');
});
