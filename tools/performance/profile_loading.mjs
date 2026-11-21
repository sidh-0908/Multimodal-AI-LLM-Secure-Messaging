import assert from 'node:assert/strict';
import { readFile, realpath, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Browser } from '../e2e/cdp.mjs';

// Run against the disposable workload created by seed.py and services.ps1.
// Browser HTTP caches are disabled. Vite transforms/OS caches can still warm.
const option = (key, fallback) => process.argv.find(value => value.startsWith(`--${key}=`))?.slice(key.length + 3) ?? fallback;
const workspace = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const artifactRoot = await realpath(resolve(workspace, '.validation-performance'));
const artifacts = await realpath(resolve(option('artifacts', '.validation-performance/after')));
const contained = (parent, child) => {
  const difference = relative(parent, child);
  return difference !== '' && difference !== '..' && !difference.startsWith(`..\\`) && !difference.startsWith('../') && !isAbsolute(difference);
};
assert.ok(contained(artifactRoot, artifacts), 'Artifacts must be a disposable directory below .validation-performance');
assert.ok(contained(artifacts, await realpath(resolve(artifacts, 'e2e.db'))), 'Benchmark database must remain inside its artifact directory');
const accountsPath = await realpath(resolve(option('accounts', resolve(artifacts, 'accounts.json'))));
assert.ok(contained(artifactRoot, accountsPath), 'Accounts must come from the disposable performance workload');
const accounts = JSON.parse(await readFile(accountsPath, 'utf8'));
assert.match(accounts.recipient.username, /^perf_user_\d+$/);
assert.ok(Number.isSafeInteger(accounts.chat_id) && accounts.chat_id > 0);
const localOrigin = value => {
  const url = new URL(value);
  assert.ok(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname), 'Only local HTTP services are supported');
  assert.ok(url.pathname === '/' && !url.search && !url.hash && !url.username && !url.password);
  return url.origin;
};
const origin = localOrigin(option('origin', 'http://127.0.0.1:5202'));
const apiOrigin = localOrigin(option('api', 'http://127.0.0.1:8032'));
const chromeOrigin = localOrigin(option('chrome', 'http://127.0.0.1:9252'));
const runs = Number(option('runs', '5'));
assert.ok(Number.isSafeInteger(runs) && runs >= 1 && runs <= 20, 'Runs must be an integer from 1 to 20');
const label = option('label', 'loading');
const deadline = async (promise, message, ms = 30000) => {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })]); }
  finally { clearTimeout(timer); }
};
const median = values => {
  const ordered = [...values].sort((left, right) => left - right);
  return ordered.length % 2 ? ordered[(ordered.length - 1) / 2] : (ordered[ordered.length / 2 - 1] + ordered[ordered.length / 2]) / 2;
};
const waitForService = async (url, name) => {
  const expires = Date.now() + 30000;
  while (Date.now() < expires) {
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(1500) });
      if (response.ok) { await response.body?.cancel(); return; }
      await response.body?.cancel();
    } catch { /* Helpers start asynchronously; keep startup outside samples. */ }
    await new Promise(done => setTimeout(done, 100));
  }
  throw new Error(`${name} did not become ready at ${url}`);
};
await Promise.all([
  waitForService(`${apiOrigin}/`, 'Benchmark API'),
  waitForService(`${origin}/`, 'Benchmark frontend'),
  waitForService(`${chromeOrigin}/json/list`, 'Headless Chrome'),
]);
const loginResponse = await fetch(`${apiOrigin}/login`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username: accounts.recipient.username, password: accounts.password }),
  signal: AbortSignal.timeout(20000),
});
assert.equal(loginResponse.status, 200, 'The real benchmark account must authenticate successfully');
const session = await loginResponse.json();
assert.equal(session.user_id, accounts.recipient.user_id);
assert.ok(session.access_token);
const user = { user_id: session.user_id, username: session.username ?? accounts.recipient.username, name: session.name };
const browser = await deadline(Browser.connect(chromeOrigin), 'Chrome did not connect');
const originalSend = browser.send.bind(browser);
browser.send = (method, params) => deadline(originalSend(method, params), `Chrome command timed out: ${method}`, 20000);
const samples = [];
const requests = [];
const responses = [];
const runtimeErrors = [];
const apiFailures = () => responses.filter(response => new URL(response.url).origin === apiOrigin)
  .map(response => ({ path: new URL(response.url).pathname, status: response.status }));
browser.socket.addEventListener('message', event => {
  const message = JSON.parse(String(event.data));
  if (message.method === 'Network.requestWillBeSent') requests.push({ at: performance.now(), url: message.params.request.url, type: message.params.type });
  if (message.method === 'Network.responseReceived' && message.params.response.status >= 400) {
    const { url, status } = message.params.response;
    responses.push({ url, status });
  }
  if (message.method === 'Runtime.exceptionThrown') runtimeErrors.push(message.params.exceptionDetails?.exception?.description ?? message.params.exceptionDetails?.text);
});
const sectionChecks = [
  ['/contacts', `!!document.querySelector('.contacts-page [data-contact-id]') && !document.querySelector('.contacts-page [aria-busy="true"]') && !document.querySelector('.contacts-error')`],
  ['/security', `!!document.querySelector('.security-center-page .sc-stats[aria-busy="false"] .security-center-stat-value') && /[0-9]/.test(document.querySelector('.security-center-stat-value').textContent) && !document.querySelector('.security-center-page .sc-error')`],
  ['/reports', `!!document.querySelector('.reports-page [data-report-id]') && !document.querySelector('.reports-list[aria-busy="true"]') && !document.querySelector('.reports-error')`],
  ['/settings', `!!document.querySelector('.settings-page .settings-about-grid[aria-busy="false"]') && !!document.querySelector('.settings-page button[role="switch"]') && !document.querySelector('.settings-about-error')`],
  ['/unknown', `!!document.querySelector('.chat-workspace .conversation-rows[aria-busy="false"] [data-chat-id]')`],
  ['/chats', `!!document.querySelector('.chat-workspace .conversation-rows[aria-busy="false"] [data-chat-id]')`],
];
const sample = async (operation, run, action, ready) => {
  const requestStart = requests.length;
  const errorStart = runtimeErrors.length;
  const responseStart = responses.length;
  await browser.evaluate('performance.clearResourceTimings(); performance.setResourceTimingBufferSize(10000)');
  const started = performance.now();
  await action();
  await browser.wait(ready, 60000);
  const ms = Math.round((performance.now() - started) * 100) / 100;
  const resources = await browser.evaluate(`performance.getEntriesByType('resource').map(resource => ({
    path: new URL(resource.name).pathname, initiator: resource.initiatorType,
    transfer_bytes: resource.transferSize, encoded_bytes: resource.encodedBodySize, decoded_bytes: resource.decodedBodySize,
    duration_ms: Math.round(resource.duration * 100) / 100
  }))`);
  const phaseRequests = requests.slice(requestStart);
  const scripts = resources.filter(resource => resource.initiator === 'script' || /\.(?:m?js|tsx?)(?:$|\?)/.test(resource.path));
  const phaseErrors = runtimeErrors.slice(errorStart);
  const item = {
    operation, run, ms, request_count: phaseRequests.length, resource_count: resources.length,
    javascript_resource_count: scripts.length,
    javascript_encoded_bytes: scripts.reduce((sum, resource) => sum + resource.encoded_bytes, 0),
    javascript_decoded_bytes: scripts.reduce((sum, resource) => sum + resource.decoded_bytes, 0),
    lucide_request_count: phaseRequests.filter(request => request.url.includes('lucide')).length,
    api_request_count: phaseRequests.filter(request => request.url.startsWith(`${apiOrigin}/`)).length,
    http_errors: responses.slice(responseStart).map(response => ({ origin: new URL(response.url).origin, path: new URL(response.url).pathname, status: response.status })),
    resources,
  };
  samples.push(item);
  console.log(JSON.stringify({ ...item, resources: undefined }));
  assert.deepEqual(phaseErrors, [], `${operation} must render without runtime exceptions`);
  assert.deepEqual(apiFailures(), [], `${operation} must not hide failed application API requests`);
};
const persist = async extra => {
  const operations = [...new Set(samples.map(item => item.operation))];
  const summaries = operations.map(operation => {
    const values = samples.filter(item => item.operation === operation);
    const fields = ['ms', 'request_count', 'resource_count', 'javascript_resource_count', 'javascript_encoded_bytes', 'javascript_decoded_bytes', 'lucide_request_count', 'api_request_count'];
    return { operation, n: values.length, ...Object.fromEntries(fields.map(field => [`median_${field}`, median(values.map(item => item[field]))])) };
  });
  const result = {
    label, captured_at_utc: new Date().toISOString(), origin, api_origin: apiOrigin, requested_runs: runs,
    methodology: 'Actual authenticated isolated application. Browser HTTP cache disabled for every sample; server transforms, OS caches, connection reuse, and browser module maps may warm. Cold document samples navigate via about:blank; section samples use the actual navigation links. DOM checks poll at 150 ms. Durations include this observation granularity and completion of populated UI markers. Resource Timing bytes may be zero for cross-origin resources without Timing-Allow-Origin. In-app resource counts describe new loads during that transition, not total resident modules. Login uses a real HTTP request; credentials and tokens are never written by this profiler. Automatic read-watermark requests may update the disposable database.',
    first_round_samples: samples.filter(item => item.run === 1), summaries, samples,
    runtime_errors: runtimeErrors,
    http_errors: responses.map(response => ({ origin: new URL(response.url).origin, path: new URL(response.url).pathname, status: response.status })),
    ...extra,
  };
  await writeFile(resolve(artifacts, 'loading-profile.json'), `${JSON.stringify(result, null, 2)}\n`, 'utf8');
};
try {
  await browser.send('Page.addScriptToEvaluateOnNewDocument', { source: 'performance.setResourceTimingBufferSize(10000)' });
  await browser.send('Network.setCacheDisabled', { cacheDisabled: true });
  await browser.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
  for (let run = 1; run <= runs; run++) {
    await browser.send('Page.navigate', { url: 'about:blank' });
    await browser.wait("location.href === 'about:blank'");
    await browser.send('Storage.clearDataForOrigin', { origin, storageTypes: 'local_storage' });
    await sample('login_document', run,
      () => browser.send('Page.navigate', { url: `${origin}/login` }),
      `location.pathname === '/login' && !!document.querySelector('input[autocomplete="username"]') && !!document.querySelector('button[type="submit"]')`);
    await browser.evaluate(`localStorage.setItem('securechat_user', ${JSON.stringify(JSON.stringify(user))}); localStorage.setItem('securechat_token', ${JSON.stringify(session.access_token)});`);
    await browser.send('Page.navigate', { url: 'about:blank' });
    await browser.wait("location.href === 'about:blank'");
    await sample('authenticated_chat_document', run,
      () => browser.send('Page.navigate', { url: `${origin}/chats/${accounts.chat_id}` }),
      `location.pathname === '/chats/${accounts.chat_id}' && !!document.querySelector('[data-message-id]') && !!document.querySelector('textarea:not(:disabled)') && !!document.querySelector('nav[aria-label="Main navigation"]')`);
    for (let round = 0; round < 2; round++) {
      for (const [path, ready] of sectionChecks) {
        await sample(`section_${path.slice(1)}_${round === 0 ? 'first' : 'return'}`, run,
          () => browser.evaluate(`(()=>{const link = document.querySelector('nav[aria-label="Main navigation"] a[href="${path}"]'); if(!link) throw new Error('Missing navigation link: ${path}'); link.click();})()`),
          `location.pathname === ${JSON.stringify(path)} && (${ready})`);
      }
    }
    assert.deepEqual(apiFailures(), [], 'The completed run must have no failed application API requests');
    assert.deepEqual(runtimeErrors, [], 'The completed run must have no runtime exceptions');
    await persist({ passed: true, completed_runs: run });
  }
} catch (error) {
  await persist({ passed: false, error: error.stack });
  throw error;
} finally {
  await browser.send('Network.setCacheDisabled', { cacheDisabled: false }).catch(() => {});
  browser.close();
}
