// Real local services with one injected HTTP failure and a delayed real response.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Browser } from '../e2e/cdp.mjs';

const option = (key, fallback) => process.argv.find(arg => arg.startsWith(`--${key}=`))?.slice(key.length + 3) ?? fallback;
const artifacts = resolve(option('artifacts', '.validation-performance/final'));
const origin = option('origin', 'http://127.0.0.1:5203');
const apiOrigin = option('api', 'http://127.0.0.1:8033');
const session = JSON.parse(await readFile(resolve(artifacts, 'session.json'), 'utf8'));
const browser = await Browser.connect(option('chrome', 'http://127.0.0.1:9253'));
const checks = [];
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const check = (name, condition) => { assert.ok(condition, name); checks.push(name); console.log(name); };
const wait = async (predicate, timeout = 15000) => {
  const deadline = Date.now() + timeout;
  while (!predicate()) { if (Date.now() > deadline) throw new Error('Recovery condition timed out'); await pause(25); }
};
const api = async (path, method = 'GET', body, token = session.recipient.access_token) => {
  const response = await fetch(apiOrigin + path, { method, signal: AbortSignal.timeout(20000),
    headers: { Authorization: `Bearer ${token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}) });
  const result = await response.json();
  assert.equal(response.status, 200, `${method} ${path}: ${JSON.stringify(result).slice(0, 250)}`);
  return result;
};
const send = text => api('/messages/send', 'POST', { chat_id: 1, sender_id: session.sender.user_id,
  recipient_id: session.recipient.user_id, message_text: text, client_message_id: randomUUID() }, session.sender.access_token);
const visible = text => `Array.from(document.querySelectorAll('[data-message-id]')).some(e=>e.textContent.includes(${JSON.stringify(text)}))`;
let failNextJobs = false;
let failedJobs = 0;
let successfulJobRetries = 0;
let holdOlder = false;
let heldResponse;
const interceptionErrors = [];
const intercept = async params => {
  const path = new URL(params.request.url).pathname;
  if (path.endsWith('/analysis-jobs')) {
    if (failNextJobs) {
      failNextJobs = false;
      failedJobs += 1;
      await browser.send('Fetch.fulfillRequest', { requestId: params.requestId, responseCode: 503,
        responseHeaders: [{ name: 'Content-Type', value: 'application/json' },
          { name: 'Access-Control-Allow-Origin', value: origin },
          { name: 'Access-Control-Allow-Credentials', value: 'true' }],
        body: Buffer.from(JSON.stringify({ detail: 'Injected temporary analysis-status outage.' })).toString('base64') });
      return;
    }
    if (failedJobs && params.responseStatusCode === 200) successfulJobRetries += 1;
  }
  if (holdOlder && path === '/messages/1' && new URL(params.request.url).searchParams.has('before_message_id')) {
    holdOlder = false;
    heldResponse = params;
    return;
  }
  await browser.send('Fetch.continueRequest', { requestId: params.requestId });
};
browser.socket.addEventListener('message', event => {
  const message = JSON.parse(String(event.data));
  if (message.method === 'Fetch.requestPaused') void intercept(message.params).catch(error => interceptionErrors.push(error.message));
});
try {
  await browser.send('Storage.clearDataForOrigin', { origin, storageTypes: 'local_storage' });
  await browser.send('Page.navigate', { url: origin + '/login' });
  await browser.wait(`!!document.querySelector('input[autocomplete="username"]')`, 30000);
  for (const [selector, value] of [['input[autocomplete="username"]', 'perf_user_1'], ['input[autocomplete="current-password"]', session.password]]) {
    await browser.evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
  }
  await browser.evaluate(`document.querySelector('button[type="submit"]').click()`);
  await browser.wait(`location.pathname==='/chats'`, 30000);
  await browser.send('Page.navigate', { url: origin + '/chats/1' });
  await browser.wait(`!!document.querySelector('[data-message-id]')&&!!document.querySelector('textarea:not(:disabled)')`, 30000);
  await pause(1200);
  await browser.send('Fetch.enable', { patterns: [
    { urlPattern: `${apiOrigin}/chats/1/analysis-jobs*`, requestStage: 'Response' },
    { urlPattern: `${apiOrigin}/messages/1?*`, requestStage: 'Response' },
  ] });
  const socketCount = browser.events.filter(event => event.method === 'Network.webSocketCreated').length;
  failNextJobs = true;
  const text = `Transient recovery ${randomUUID()}`;
  await send(text);
  await wait(() => failedJobs === 1);
  await browser.wait(`!!document.querySelector('.chat-message-scroll [role="alert"]')`);
  check('Temporary analysis-status failure is visible', true);
  await wait(() => successfulJobRetries > 0);
  await browser.wait(`!document.querySelector('.chat-message-scroll [role="alert"]')`);
  await browser.wait(visible(text));
  check('Analysis-status request retries successfully without another socket event', true);
  check('Recovery does not require socket reconnect or browser refresh', socketCount === browser.events.filter(event => event.method === 'Network.webSocketCreated').length);
  check('Recovered message is displayed once', await browser.evaluate(`Array.from(document.querySelectorAll('[data-message-id]')).filter(e=>e.textContent.includes(${JSON.stringify(text)})).length===1`));

  holdOlder = true;
  await browser.evaluate(`(()=>{const e=document.querySelector('.chat-message-scroll');e.scrollTop=0;e.dispatchEvent(new Event('scroll'));})()`);
  await wait(() => heldResponse !== undefined);
  check('Older history response is held after a real successful API read', heldResponse.responseStatusCode === 200);
  await api('/chats/1/messages', 'DELETE');
  await browser.wait(`document.querySelectorAll('[data-message-id]').length===0`);
  // chat.changed may already have cancelled this request; either outcome must
  // leave the cleared timeline empty. No synthetic success response is supplied.
  await browser.send('Fetch.continueRequest', { requestId: heldResponse.requestId }).catch(() => {});
  heldResponse = undefined;
  await pause(1000);
  check('A delayed pre-clear history response cannot restore cleared rows', await browser.evaluate(`document.querySelectorAll('[data-message-id]').length===0`));
  const empty = await api('/messages/1?limit=50&after_message_id=0');
  check('Zero delta cursor accepts an empty cleared conversation', empty.messages.length === 0);
  const first = `First message after clear ${randomUUID()}`;
  await send(first);
  await browser.wait(visible(first));
  check('An empty conversation receives its first message without refresh', await browser.evaluate(`document.querySelectorAll('[data-message-id]').length===1`));
  check('Interception finished without unexpected errors', interceptionErrors.length === 0);
  await writeFile(resolve(artifacts, 'recovery-results.json'), JSON.stringify({ passed: true, assertions: checks.length,
    checks, injected_http_failures: failedJobs, successful_job_retries: successfulJobRetries,
    delayed_response: 'Actual older-history response, captured before clearing an isolated conversation.' }, null, 2));
} catch (error) {
  await writeFile(resolve(artifacts, 'recovery-results.json'), JSON.stringify({ passed: false, checks, error: error.stack,
    injected_http_failures: failedJobs, successful_job_retries: successfulJobRetries, interceptionErrors }, null, 2));
  throw error;
} finally {
  await browser.send('Fetch.disable').catch(() => {});
  browser.close();
}
