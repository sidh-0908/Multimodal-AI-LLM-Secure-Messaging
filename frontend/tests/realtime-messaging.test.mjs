import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import ts from 'typescript';

const moduleUrl = source => `data:text/javascript;base64,${Buffer.from(ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText).toString('base64')}`;
const read = name => readFile(new URL(`../src/${name}.ts`, import.meta.url), 'utf8');
const apiUrl = moduleUrl((await read('services/api')).replace('import.meta.env.VITE_API_BASE_URL', "'http://127.0.0.1:8032'"));
const confidenceUrl = moduleUrl(await read('utils/confidence'));
const displayUrl = moduleUrl(await read('utils/analysisDisplay'));
const analysisUrl = moduleUrl(await read('services/analysisRefresh'));
const sharedUrl = moduleUrl(await read('services/sharedRequest'));
const realtimeUrl = moduleUrl((await read('services/realtimeService')).replace("from './api'", `from '${apiUrl}'`));
const { RealtimeClient } = await import(realtimeUrl);
const { mergeMessagePage } = await import(moduleUrl(await read('utils/messageTimeline')));
let sequence = 0;
const service = async () => import(`${moduleUrl((await read('services/chatService'))
  .replace("from './api'", `from '${apiUrl}'`)
  .replace("from '@/utils/confidence'", `from '${confidenceUrl}'`)
  .replace("from '@/utils/analysisDisplay'", `from '${displayUrl}'`)
  .replace("from './analysisRefresh'", `from '${analysisUrl}'`)
  .replace("from './sharedRequest'", `from '${sharedUrl}'`))}#${++sequence}`);

const originals = { window: globalThis.window, localStorage: globalThis.localStorage, fetch: globalThis.fetch };
const storage = new Map([['securechat_token', 'owner-token']]);
const target = new EventTarget();
Object.assign(target, { location: { href: 'http://localhost:5202/chats' }, setTimeout, clearTimeout });
globalThis.window = target;
globalThis.localStorage = { getItem: key => storage.get(key) ?? null };
test.after(() => Object.assign(globalThis, originals));
test.beforeEach(() => storage.set('securechat_token', 'owner-token'));
const json = data => new Response(JSON.stringify(data), { headers: { 'content-type': 'application/json' } });
const message = (id, extra = {}) => ({ message_id: id, chat_id: 7, sender_id: 2,
  message_text: `Message ${id}`, sent_at: '2026-11-03 12:00:00', ...extra });
const page = (messages, extra = {}) => ({ chat_id: 7, messages, has_more: false,
  next_before_message_id: messages[0]?.message_id ?? null, cleared_before_message_id: 0, ...extra });

class FakeSocket extends EventTarget {
  readyState = 0;
  sent = [];
  constructor(url) { super(); this.url = url; }
  open() { this.readyState = 1; this.dispatchEvent(new Event('open')); }
  send(value) { this.sent.push(JSON.parse(value)); }
  receive(value) { this.dispatchEvent(new MessageEvent('message', { data: JSON.stringify(value) })); }
  close(code = 1000) {
    if (this.readyState === 3) return;
    this.readyState = 3;
    this.dispatchEvent(Object.assign(new Event('close'), { code }));
  }
}

test('one authenticated socket serves all consumers and reconnects with catch-up notification', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const sockets = [];
  const client = new RealtimeClient(url => { const socket = new FakeSocket(url); sockets.push(socket); return socket; }, 'https://chat.example.test/api');
  const events = [];
  const unsubscribe = client.subscribe(event => events.push(event));
  const releaseA = client.acquire('owner-token');
  const releaseB = client.acquire('owner-token');
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].url, 'wss://chat.example.test/api/ws/messages');
  assert.ok(!sockets[0].url.includes('owner-token'));
  sockets[0].receive({ type: 'message.created', chat_id: 7, message_id: 8 });
  sockets[0].receive(null);
  sockets[0].receive([]);
  sockets[0].receive({ type: 99 });
  assert.equal(events.length, 0, 'Unauthenticated frames are not delivered');
  sockets[0].open();
  assert.deepEqual(sockets[0].sent, [{ type: 'authenticate', token: 'owner-token' }]);
  sockets[0].receive({ type: 'ready' });
  sockets[0].receive({ type: 'message.created', chat_id: 7, message_id: 8 });
  assert.equal(client.isConnected(), true);
  assert.equal(events.at(-1).message_id, 8);
  sockets[0].close(1013);
  assert.equal(client.isConnected(), false);
  t.mock.timers.tick(500);
  assert.equal(sockets.length, 2);
  sockets[1].open(); sockets[1].receive({ type: 'ready' });
  assert.equal(events.filter(event => event.type === 'ready').length, 2, 'Each reconnection requests catch-up');
  releaseA(); releaseB();
  t.mock.timers.tick(100);
  assert.equal(sockets[1].readyState, 3);
  t.mock.timers.tick(30_000);
  assert.equal(sockets.length, 2, 'Released providers do not reconnect');
  unsubscribe();
});

test('StrictMode reacquisition shares the socket and stale account frames are ignored', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const sockets = [];
  const client = new RealtimeClient(url => { const socket = new FakeSocket(url); sockets.push(socket); return socket; }, 'http://localhost:8032');
  const events = [];
  client.subscribe(event => events.push(event));
  client.acquire('owner-token')();
  const release = client.acquire('owner-token');
  t.mock.timers.tick(100);
  assert.equal(sockets.length, 1);
  const otherRelease = client.acquire('different-account');
  sockets[0].receive({ type: 'ready' });
  sockets[0].receive({ type: 'message.created', message_id: 999 });
  assert.equal(events.length, 0);
  sockets[1].open(); sockets[1].receive({ type: 'ready' });
  assert.equal(sockets[1].sent[0].token, 'different-account');
  client.reconnect(true);
  assert.equal(sockets[1].readyState, 3, 'Network return replaces a socket that still appears open');
  assert.equal(sockets.length, 3);
  release(); otherRelease(); t.mock.timers.tick(100);
  assert.equal(sockets[2].readyState, 3);
});

test('dead sockets are detected by heartbeat and rejected authentication never retries indefinitely', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const sockets = [];
  const client = new RealtimeClient(url => { const socket = new FakeSocket(url); sockets.push(socket); return socket; }, 'http://localhost:8032');
  const release = client.acquire('owner-token');
  sockets[0].open(); sockets[0].receive({ type: 'ready' });
  t.mock.timers.tick(20_000);
  assert.deepEqual(sockets[0].sent.at(-1), { type: 'ping' });
  t.mock.timers.tick(10_000);
  assert.equal(sockets[0].readyState, 3);
  t.mock.timers.tick(500);
  let expired = 0;
  const expire = () => { expired += 1; };
  window.addEventListener('securechat:unauthorized', expire);
  sockets[1].open(); sockets[1].close(4401);
  assert.equal(expired, 1);
  t.mock.timers.tick(30_000);
  assert.equal(sockets.length, 2);
  release(); t.mock.timers.tick(100);
  window.removeEventListener('securechat:unauthorized', expire);
});

test('bounded-page merging preserves older history, ordering and concurrent sends without duplicates', () => {
  const current = Array.from({ length: 600 }, (_, index) => message(index + 1));
  const incoming = [message(603), message(601), message(602), message(602), message(600)];
  const merged = mergeMessagePage(current, incoming);
  assert.equal(merged.length, 603);
  assert.deepEqual(merged.map(item => item.message_id), Array.from({ length: 603 }, (_, index) => index + 1));
  assert.equal(merged[0], current[0], 'Unchanged rows preserve their identity');
  assert.equal(mergeMessagePage(merged, incoming), merged, 'Unchanged snapshots do not rerender the timeline');
  const updated = mergeMessagePage(merged, [message(600, { analysis: { analysis_id: 90 } })]);
  assert.equal(updated[599].analysis.analysis_id, 90);
  assert.equal(mergeMessagePage(updated, [message(600, { analysis: { analysis_id: 89 } })])[599].analysis.analysis_id, 90);
  assert.equal(mergeMessagePage(updated, [message(600, { analysis: undefined })])[599].analysis, undefined);
});

test('recent-message reads are bounded, shared, cached and invalidated by actual conversation changes', async () => {
  const calls = [];
  globalThis.fetch = async (url, options) => { calls.push({ url, options }); return json(page([message(20)], { has_more: true })); };
  const { chatService } = await service();
  const [a, b] = await Promise.all([chatService.getMessagePage(7), chatService.getMessagePage(7)]);
  assert.equal(calls.length, 1);
  assert.equal(a, b);
  assert.equal(new URL(calls[0].url).searchParams.get('limit'), '50');
  assert.equal(calls[0].options.headers.get('Authorization'), 'Bearer owner-token');
  assert.equal(await chatService.getMessagePage(7), a);
  chatService.invalidateConversations(7);
  await chatService.getMessagePage(7);
  assert.equal(calls.length, 2);
  await chatService.getMessagePage(7, { beforeMessageId: 20 });
  assert.equal(new URL(calls.at(-1).url).searchParams.get('before_message_id'), '20');
  await chatService.getMessagePage(7, { afterMessageId: 20 });
  assert.equal(new URL(calls.at(-1).url).searchParams.get('after_message_id'), '20');
  await chatService.getMessagePage(7, { search: '%literal_', beforeMessageId: 20 });
  assert.equal(new URL(calls.at(-1).url).searchParams.get('search'), '%literal_');
});

test('a cancelled message consumer cannot poison another shared read or leak a prior account cache', async () => {
  let finish;
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; return new Promise(resolve => { finish = resolve; }); };
  const { chatService } = await service();
  const controller = new AbortController();
  const first = chatService.getMessagePage(7, { signal: controller.signal });
  const second = chatService.getMessagePage(7);
  controller.abort();
  await assert.rejects(first, { name: 'AbortError' });
  finish(json(page([message(31)])));
  assert.equal((await second).messages[0].message_id, 31);
  assert.equal(calls, 1);
  storage.set('securechat_token', 'other-account');
  assert.equal(chatService.getCachedMessagePage(7), null);
  globalThis.fetch = async () => { calls += 1; return json(page([])); };
  assert.deepEqual((await chatService.getMessagePage(7)).messages, []);
  assert.equal(calls, 2);
});

test('conversation caching and read watermarks avoid repeated requests without hiding newer reads', async () => {
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    return json(url.endsWith('/chats') ? { chats: [{ chat_id: 7, participant_id: 2, unread_count: 4 }] } : {});
  };
  const { chatService } = await service();
  await Promise.all([chatService.getChats(), chatService.getChats()]);
  await chatService.getChats();
  assert.equal(calls.length, 1);
  await Promise.all([chatService.markChatRead(7, 20), chatService.markChatRead(7, 20)]);
  await chatService.markChatRead(7, 19);
  assert.equal(calls.length, 2);
  await chatService.markChatRead(7, 21);
  assert.equal(calls.length, 3);
  await chatService.getChats();
  assert.equal(calls.length, 4, 'A saved read receipt invalidates the unread conversation snapshot');
  await chatService.getChats({ force: true });
  assert.equal(calls.length, 5, 'Explicit refresh always revalidates');
});
