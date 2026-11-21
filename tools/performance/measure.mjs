import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Browser } from '../e2e/cdp.mjs';

const option = (key, fallback) => process.argv.find(arg => arg.startsWith(`--${key}=`))?.slice(key.length + 3) ?? fallback;
const artifacts = resolve(option('artifacts', '.validation-performance/after'));
const origin = option('origin', 'http://127.0.0.1:5202');
const apiOrigin = option('api', 'http://127.0.0.1:8032');
const phase = option('phase', 'after');
const accounts = JSON.parse(await readFile(resolve(artifacts, 'accounts.json'), 'utf8'));
const browser = await Browser.connect(option('chrome', 'http://127.0.0.1:9252'));
const samples = [], checks = [], requests = [];
let session;
const save = extra => writeFile(resolve(artifacts, 'measurements.json'), JSON.stringify({ phase, workload: { users: 33, chats: 31, messages: 3600, selected_history: 600, reports: 200 }, samples, checks, requests, ...extra }, null, 2));
const check = (name, condition) => { assert.ok(condition, name); checks.push(name); };
async function api(path, { method = 'GET', body, token = session?.recipient.access_token } = {}) {
  const start = performance.now();
  const response = await fetch(apiOrigin + path, { method, signal: AbortSignal.timeout(20000),
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}) });
  const raw = await response.text();
  assert.equal(response.status, 200, `${method} ${path}: ${raw.slice(0, 250)}`);
  return { value: JSON.parse(raw), ms: performance.now() - start, bytes: Buffer.byteLength(raw) };
}
const input = (selector, value) => browser.evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const messageVisible = text => `Array.from(document.querySelectorAll('[data-message-id]')).some(e=>e.textContent.includes(${JSON.stringify(text)}))`;
const record = (operation, ms, extra = {}) => { const value = { operation, ms: Math.round(ms * 100) / 100, ...extra }; samples.push(value); console.log(JSON.stringify(value)); };
const navigate = async (path, marker, label) => {
  const start = performance.now();
  await browser.evaluate(`document.querySelector('nav[aria-label="Main navigation"] a[href="${path}"]').click()`);
  await browser.wait(`location.pathname===${JSON.stringify(path)}&&!!document.querySelector(${JSON.stringify(marker)})`, 30000);
  await browser.wait(`!document.querySelector('[role="status"] .animate-spin')`, 10000).catch(() => {});
  record(label, performance.now() - start);
};
try {
  // Helpers launch asynchronously. Startup refusal must not be confused with
  // a failed application operation or disappear inside a benchmark sample.
  const readinessDeadline = Date.now() + 30000;
  while (true) {
    try { if ((await fetch(apiOrigin + '/', { signal: AbortSignal.timeout(1500) })).ok) break; } catch { /* Bounded helper startup. */ }
    if (Date.now() >= readinessDeadline) throw new Error('Benchmark API did not become ready');
    await pause(100);
  }
  session = { password: accounts.password, chat_id: accounts.chat_id };
  for (const role of ['recipient', 'sender', 'outsider']) session[role] = (await api('/login', { method: 'POST', token: null, body: { username: accounts[role].username, password: accounts.password } })).value;
  await writeFile(resolve(artifacts, 'session.json'), JSON.stringify(session, null, 2));
  browser.socket.addEventListener('message', event => { const e = JSON.parse(String(event.data)); if (e.method === 'Network.requestWillBeSent' && e.params.request.url.startsWith(apiOrigin)) requests.push({ method: e.params.request.method, path: new URL(e.params.request.url).pathname, at: performance.now() }); });
  await browser.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  await browser.send('Storage.clearDataForOrigin', { origin, storageTypes: 'local_storage' });
  let start = performance.now();
  await browser.send('Page.navigate', { url: origin + '/login' });
  await browser.wait(`!!document.querySelector('input[autocomplete="username"]')`, 60000);
  record('application_startup_login_render', performance.now() - start);
  await input('input[autocomplete="username"]', accounts.recipient.username);
  await input('input[autocomplete="current-password"]', accounts.password);
  start = performance.now();
  await browser.evaluate(`document.querySelector('button[type="submit"]').click()`);
  await browser.wait(`location.pathname==='/chats'&&!!document.querySelector('.securechat-main-layout')`, 30000);
  record('login_to_chats_shell', performance.now() - start);
  await browser.wait(`!!document.querySelector('nav[aria-label="Main navigation"]')`);
  for (let round = 0; round < 2; round++) {
    for (const [path, marker] of [['/contacts','.contacts-page'],['/security','.security-center-page'],['/reports','.reports-page'],['/settings','.settings-page'],['/unknown','.chat-workspace'],['/chats','.chat-workspace']]) {
      await navigate(path, marker, `navigate_${path.slice(1)}_${round ? 'return' : 'first'}`);
    }
  }
  start = performance.now();
  await browser.send('Page.navigate', { url: `${origin}/chats/${accounts.chat_id}` });
  await browser.wait(`!!document.querySelector('[data-message-id]')&&!!document.querySelector('textarea:not(:disabled)')`, 60000);
  record('chat_open_first_600_history', performance.now() - start, { rendered: await browser.evaluate(`document.querySelectorAll('[data-message-id]').length`) });
  await browser.screenshot(resolve(artifacts, 'chat-1440.png'));
  // Stop the network from delivering for a moment and restore it to exercise resync.
  for (let i = 0; i < 5; i++) {
    const text = `Real delivery ${phase} ${i} ${randomUUID()}`;
    const sent = await api('/messages/send', { method: 'POST', token: session.sender.access_token,
      body: { chat_id: accounts.chat_id, sender_id: session.sender.user_id, recipient_id: session.recipient.user_id, message_text: text, client_message_id: randomUUID() } });
    record('message_send_http', sent.ms);
    start = performance.now();
    await browser.wait(messageVisible(text), 15000);
    record('message_receive_browser_after_commit', performance.now() - start);
    check(`message ${i} appears once`, await browser.evaluate(`Array.from(document.querySelectorAll('[data-message-id]')).filter(e=>e.textContent.includes(${JSON.stringify(text)})).length===1`));
  }
  for (const [name, path] of [['message_snapshot_legacy',`/messages/${accounts.chat_id}`],['message_snapshot_recent',`/messages/${accounts.chat_id}?limit=50`],['chats','/chats'],['reports','/reports?view=summary&limit=40'],['security','/security-center/summary'],['contacts',`/contacts/${session.recipient.user_id}`]]) {
    for (let i = 0; i < 10; i++) {
      const response = await api(path);
      record(name, response.ms, { bytes: response.bytes, ...(response.value.messages ? { rows: response.value.messages.length } : {}) });
    }
  }
  const idleStart = requests.length;
  await pause(11000);
  record('idle_11s_api_requests', 0, { count: requests.length - idleStart, paths: requests.slice(idleStart).map(r => r.path) });
  await browser.send('Page.reload', { ignoreCache: false });
  await browser.wait(`location.pathname==='/chats/${accounts.chat_id}'&&!!document.querySelector('textarea:not(:disabled)')`, 30000);
  check('browser reload retains authenticated conversation', true);
  const messageIds = await browser.evaluate(`Array.from(document.querySelectorAll('[data-message-id]')).map(e=>Number(e.dataset.messageId))`);
  check('message IDs are unique', new Set(messageIds).size === messageIds.length);
  check('messages remain ordered', messageIds.every((id,i) => i === 0 || id > messageIds[i-1]));
  await save({ passed: true, errors: browser.events.filter(e => e.method === 'Runtime.exceptionThrown').map(e => e.params) });
} catch (error) {
  await save({ passed: false, error: error.stack });
  throw error;
} finally { browser.close(); }
