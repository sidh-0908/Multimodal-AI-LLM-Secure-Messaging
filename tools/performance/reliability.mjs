// Actual authenticated HTTP, WebSockets and Chrome; no delivery or model mocks.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { Browser } from '../e2e/cdp.mjs';

const option = (key, fallback) => process.argv.find(arg => arg.startsWith(`--${key}=`))?.slice(key.length + 3) ?? fallback;
const artifacts = resolve(option('artifacts', '.validation-performance/after'));
const origin = option('origin', 'http://127.0.0.1:5202');
const apiOrigin = option('api', 'http://127.0.0.1:8032');
const session = JSON.parse(await readFile(resolve(artifacts, 'session.json'), 'utf8'));
const browser = await Browser.connect(option('chrome', 'http://127.0.0.1:9252'));
const checks = [], samples = [], sockets = [];
const check = (name, condition) => { assert.ok(condition, name); checks.push(name); console.log(name); };
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const wait = async (predicate, timeout = 10000) => { const end = Date.now() + timeout; while (!predicate()) { if (Date.now() > end) throw new Error('Condition timed out'); await pause(20); } };
const visible = text => `Array.from(document.querySelectorAll('[data-message-id]')).some(e=>e.textContent.includes(${JSON.stringify(text)}))`;
const api = async (path, { method = 'GET', body, token = session.recipient.access_token } = {}) => {
  const start = performance.now();
  const response = await fetch(apiOrigin + path, { method, signal: AbortSignal.timeout(20000), headers: {
    Authorization: `Bearer ${token}`, ...(body && !(body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}),
  }, ...(body ? { body: body instanceof FormData ? body : JSON.stringify(body) } : {}) });
  const value = await response.json();
  return { status: response.status, value, ms: performance.now() - start };
};
const send = text => api('/messages/send', { method: 'POST', token: session.sender.access_token, body: {
  chat_id: 1, sender_id: session.sender.user_id, recipient_id: session.recipient.user_id, message_text: text, client_message_id: randomUUID(),
} });
const socket = async token => {
  const ws = new WebSocket(apiOrigin.replace('http:', 'ws:') + '/ws/messages');
  const events = [];
  ws.addEventListener('open', () => ws.send(JSON.stringify({ type: 'authenticate', token })));
  ws.addEventListener('message', e => { const value = JSON.parse(String(e.data)); events.push(value); if (value.type === 'ping') ws.send(JSON.stringify({ type: 'ping' })); });
  sockets.push(ws);
  await wait(() => events.some(event => event.type === 'ready'));
  return { ws, events };
};
const save = extra => writeFile(resolve(artifacts, 'reliability-results.json'), JSON.stringify({ checks, samples, ...extra }, null, 2));
try {
  const [recipient, sender, outsider] = await Promise.all([socket(session.recipient.access_token), socket(session.sender.access_token), socket(session.outsider.access_token)]);
  let invalidClosed;
  const invalid = new WebSocket(apiOrigin.replace('http:', 'ws:') + '/ws/messages');
  sockets.push(invalid);
  invalid.addEventListener('open', () => invalid.send(JSON.stringify({ type: 'authenticate', token: 'invalid' })));
  invalid.addEventListener('close', e => { invalidClosed = e.code; });
  await wait(() => invalidClosed !== undefined);
  check('Invalid WebSocket authentication rejected', invalidClosed === 4401);
  const burst = Array.from({ length: 20 }, (_, i) => `Burst ${i} ${randomUUID()}`);
  const responses = await Promise.all(burst.map(send));
  check('20 concurrent sends committed successfully', responses.every(response => response.status === 200));
  const ids = responses.map(response => response.value.message_id);
  await wait(() => ids.every(id => recipient.events.some(event => event.type === 'message.created' && event.message_id === id)));
  await wait(() => ids.every(id => sender.events.some(event => event.type === 'message.created' && event.message_id === id)));
  check('Recipient receives every committed burst event once', ids.every(id => recipient.events.filter(event => event.type === 'message.created' && event.message_id === id).length === 1));
  check('Sender receives own committed events', ids.every(id => sender.events.some(event => event.message_id === id)));
  check('Unrelated account receives no message events', !outsider.events.some(event => event.type === 'message.created'));
  const denied = await api('/messages/1?limit=50', { token: session.outsider.access_token });
  check('Other account cannot read conversation', [403, 404].includes(denied.status));
  await browser.wait(visible(burst.at(-1)), 15000);
  await browser.wait(`!!document.querySelector('.chat-message-scroll')`);
  const initial = await browser.evaluate(`document.querySelectorAll('[data-message-id]').length`);
  await browser.evaluate(`(()=>{const e=document.querySelector('.chat-message-scroll');e.scrollTop=0;e.dispatchEvent(new Event('scroll'));})()`);
  await browser.wait(`document.querySelectorAll('[data-message-id]').length>${initial}`, 15000);
  check('Older history loads on scroll without redesign', true);
  const loaded = await browser.evaluate(`Array.from(document.querySelectorAll('[data-message-id]')).map(e=>Number(e.dataset.messageId))`);
  check('Older pages remain chronological and unique', new Set(loaded).size === loaded.length && loaded.every((id,i) => !i || id > loaded[i-1]));
  await browser.send('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
  await pause(1000);
  const missed = `Offline catchup ${randomUUID()}`;
  check('Message persists while recipient browser is offline', (await send(missed)).status === 200);
  await browser.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  await browser.evaluate(`window.dispatchEvent(new Event('online'))`);
  await browser.wait(visible(missed), 20000);
  check('Reconnect catches up without browser refresh', true);
  await browser.evaluate(`document.querySelector('nav a[href="/contacts"]').click()`);
  await browser.wait(`location.pathname==='/contacts'`);
  const navigationMessage = `During navigation ${randomUUID()}`;
  const sentAway = await send(navigationMessage);
  await browser.wait(`Number(document.querySelector('nav a[href="/chats"] .sidebar-unread')?.textContent)>0`, 15000);
  check('Unread badge updates outside Chats', true);
  await browser.send('Page.navigate', { url: origin + '/chats/1' });
  await browser.wait(visible(navigationMessage), 15000);
  await browser.wait(`!document.querySelector('nav a[href="/chats"] .sidebar-unread')`, 15000);
  check('Read receipt clears badge after visible conversation', true);
  // Exercise actual browser sending and verify the persisted recipient view.
  const uiText = `Actual UI send ${randomUUID()}`;
  await browser.evaluate(`(()=>{const e=document.querySelector('textarea');Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(e,${JSON.stringify(uiText)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
  await browser.evaluate(`document.querySelector('textarea').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}))`);
  await browser.wait(visible(uiText), 15000);
  await wait(() => sender.events.some(event => event.type === 'message.created' && event.sender_id === session.recipient.user_id));
  const senderSnapshot = await api('/messages/1?limit=50', { token: session.sender.access_token });
  check('UI send is persisted and visible to other authenticated account', senderSnapshot.value.messages.some(message => message.message_text === uiText));
  // Enable protection only for an unknown synthetic sender; normal chat stays saved.
  const unknown = (await api('/login', { method: 'POST', body: { username: 'perf_user_3', password: session.password } })).value;
  await api('/settings/security', { method: 'PATCH', body: { ai_protection_enabled: true, unknown_sender_scanning_enabled: true } });
  const form = new FormData();
  for (const [key,value] of Object.entries({ chat_id: 2, sender_id: unknown.user_id, recipient_id: session.recipient.user_id, client_message_id: randomUUID() })) form.set(key,String(value));
  form.set('file',new Blob(['Routine maintenance meeting. No action is requested. '.repeat(25)], { type: 'text/plain' }),'performance-routine.txt');
  const upload = await api('/messages/send-attachment',{ method:'POST',body:form,token:unknown.access_token });
  check('Attachment upload commits without waiting for analysis',upload.status === 200);
  samples.push({ operation:'attachment_send',ms:upload.ms });
  let job, sawModel = false;
  const deadline = Date.now() + 180000;
  while(Date.now()<deadline) {
    const jobs=await api('/chats/2/analysis-jobs');job=jobs.value.jobs.find(value=>value.message_id===upload.value.message_id);
    if(job?.stages?.some(stage=>stage.status==='running'&&/model|llm/i.test(stage.id+' '+stage.label))){sawModel=true;break;}
    if(job && !['queued','running'].includes(job.status))break;
    await pause(250);
  }
  check('Actual Qwen model stage runs in background',sawModel);
  for(let i=0;i<5;i++) {
    const text=`During actual model ${i} ${randomUUID()}`;
    const start=performance.now();const response=await send(text);
    samples.push({operation:'send_during_model',ms:response.ms,status:response.status});
    await browser.wait(visible(text),15000);
    samples.push({operation:'receive_during_model',ms:performance.now()-start});
    check(`Normal messaging continues during model ${i}`,response.status===200);
  }
  while(Date.now()<deadline && ['queued','running'].includes(job.status)) {
    await pause(500);job=(await api('/chats/2/analysis-jobs')).value.jobs.find(value=>value.message_id===upload.value.message_id);
  }
  check('Background attachment reaches terminal persisted state',job&&!['queued','running'].includes(job.status));
  const snapshot=await api('/messages/2?limit=50');
  const analyzed=snapshot.value.messages.find(message=>message.message_id===upload.value.message_id)?.ai_analysis;
  check('Actual model verification persisted',analyzed?.model_verification_status==='verified');
  const report=await api(`/reports/${analyzed.report_id}`);
  check('Complete report persisted independently',report.status===200&&report.value.message_id===upload.value.message_id);
  const logout=await browser.evaluate(`(()=>{document.querySelector('.sidebar-logout').click();return true})()`);
  await browser.wait(`location.pathname==='/login'`);
  check('Logout clears session and returns to login',logout&&await browser.evaluate(`!localStorage.getItem('securechat_token')`));
  await save({passed:true,assertions:checks.length,model_job:job,status_message_id:sentAway.value.message_id});
} catch(error) {
  await save({passed:false,error:error.stack});throw error;
} finally {
  await browser.send('Network.emulateNetworkConditions',{offline:false,latency:0,downloadThroughput:-1,uploadThroughput:-1}).catch(()=>{});
  sockets.forEach(ws=>ws.close());browser.close();
}
