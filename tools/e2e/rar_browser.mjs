import assert from 'node:assert/strict';
import { readFile, writeFile, readdir, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { Browser } from './cdp.mjs';

const root = resolve(import.meta.dirname, '../..');
const option = (name, fallback) => process.argv.find(value => value.startsWith(`--${name}=`))?.slice(name.length + 3) || fallback;
const artifacts = resolve(root, option('artifacts', '.validation-archive-files/acceptance-live'));
const origin = option('origin', 'http://127.0.0.1:5187');
const apiOrigin = option('api', 'http://127.0.0.1:8017');
const chromeOrigin = option('chrome', 'http://127.0.0.1:9233');
let session = JSON.parse(await readFile(resolve(artifacts, 'matrix-session.json'), 'utf8'));
const manifest = JSON.parse(await readFile(resolve(root, option('manifest', '.validation-archive-files/acceptance-scenarios/manifest.json')), 'utf8'));
const expectedIds = ['original', ...manifest.scenarios.map(item => item.id)];
// Each run starts with an empty download directory so a previous export cannot
// satisfy the physical download assertion before this run's click completes.
const downloads = resolve(artifacts, 'browser-downloads', String(Date.now()));
await mkdir(downloads, { recursive: true });
const browser = await Browser.connect(chromeOrigin);
const checks = [];
const results = [];
const check = (name, condition) => { assert.ok(condition, name); checks.push(name); };
const hash = text => createHash('sha256').update(text).digest('hex');
const escaped = text => text.replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const sleep = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const click = async expression => {
  const point = await browser.evaluate(`(()=>{const e=${expression};if(!e)throw new Error('Missing click target');e.scrollIntoView({block:'center',inline:'nearest'});const r=e.getBoundingClientRect();return {x:r.x+Math.min(r.width/2,100),y:r.y+r.height/2}})()`);
  await browser.send('Input.dispatchMouseEvent', { type: 'mousePressed', button: 'left', clickCount: 1, ...point });
  await browser.send('Input.dispatchMouseEvent', { type: 'mouseReleased', button: 'left', clickCount: 1, ...point });
};
const input = async (selector, value) => browser.evaluate(`(()=>{const e=document.querySelector(${JSON.stringify(selector)});Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
const viewport = async width => { await browser.send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: false }); await sleep(150); };
const api = async path => {
  const response = await fetch(apiOrigin + path, { headers: { Authorization: `Bearer ${session.recipient.access_token}` } });
  assert.equal(response.status, 200, `Saved report request ${path}`);
  return response.json();
};
const memberNodes = file => {
  const nodes = [];
  const walk = node => { for (const member of node.security_analysis?.members_analyzed || []) { nodes.push(member); walk(member); } };
  walk(file);
  return nodes;
};
const save = async extra => writeFile(resolve(artifacts, 'frontend-results.json'), JSON.stringify({ mode: 'Real Chrome / real saved HTTP results / physical disclosure and download clicks', downloads_directory: downloads, results, assertions: checks.length, checks, ...extra }, null, 2));
try {
  const login = await fetch(apiOrigin + '/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: session.recipient.username, password: session.password }) });
  assert.equal(login.status, 200, 'Saved synthetic recipient can log in');
  session.recipient = await login.json();
  await browser.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads, eventsEnabled: true });
  await browser.send('Network.setBlockedURLs', { urls: ['http://127.0.0.1:8000/*', 'http://localhost:8000/*'] });
  await browser.send('Page.navigate', { url: 'about:blank' });
  await browser.wait(`location.href==='about:blank'&&document.readyState==='complete'`);
  await browser.send('Storage.clearDataForOrigin', { origin, storageTypes: 'local_storage' });
  await viewport(1280);
  await browser.send('Page.navigate', { url: origin + '/login' });
  await browser.wait(`!!document.querySelector('input[autocomplete="username"]')`);
  await input('input[autocomplete="username"]', session.recipient.username);
  await input('input[autocomplete="current-password"]', session.password);
  await click(`document.querySelector('button[type="submit"]')`);
  await browser.wait(`location.pathname==='/chats'&&!!document.querySelector('.securechat-main-layout')`);
  check('Actual receiver login succeeds through the UI', true);
  browser.events.length = 0;
  const deadline = Date.now() + 30 * 60 * 1000;
  while (results.length < expectedIds.length && Date.now() < deadline) {
    let next;
    for (const id of expectedIds.filter(id => !results.some(result => result.id === id))) {
      try { next = JSON.parse(await readFile(resolve(artifacts, `case-${id}.json`), 'utf8')); break; } catch (error) { if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error; }
    }
    if (!next) { await sleep(2000); continue; }
    const { scenario } = next;
    const report = await api(`/reports/${next.report.report_id}`);
    const analysis = report.analysis_result;
    const file = analysis.file_analysis;
    const security = file.security_analysis;
    const nodes = memberNodes(file);
    assert.deepEqual(file, next.report.analysis_result.file_analysis, `${scenario.id}: saved recursive result remains intact`);
    await viewport(1280);
    await browser.send('Page.navigate', { url: `${origin}/reports/${report.report_id}` });
    await browser.wait(`location.pathname==='/reports/${report.report_id}'&&!!document.querySelector('.report-details')`);
    await browser.wait(`document.querySelector('.report-result-copy > h3')?.textContent===${JSON.stringify(analysis.threat_assessment.outcome)}`);
    check(`${scenario.id}: final saved assessment renders`, true);
    check(`${scenario.id}: original parent filename remains visible`, await browser.evaluate(`document.querySelector('.report-details').textContent.includes(${JSON.stringify(scenario.filename)})`));
    await click(`document.querySelector('.report-technical-section > summary')`);
    await browser.wait(`document.querySelector('.report-technical-section').open`);
    const nodeCount = await browser.evaluate(`document.querySelectorAll('.report-file-node').length`);
    check(`${scenario.id}: every saved recursive member renders`, nodeCount === nodes.length + 1);
    for (let index = 0; index < nodeCount; index++) {
      if (!await browser.evaluate(`document.querySelectorAll('.report-file-node')[${index}].open`)) {
        await click(`document.querySelectorAll('.report-file-node')[${index}].querySelector(':scope > summary')`);
        await browser.wait(`document.querySelectorAll('.report-file-node')[${index}].open`);
      }
    }
    const disclosures = await browser.evaluate(`Array.from(document.querySelectorAll('.report-file-node details')).filter(e=>e.querySelector(':scope > summary')?.textContent==='Extracted member text').length`);
    for (let index = 0; index < disclosures; index++) {
      await click(`Array.from(document.querySelectorAll('.report-file-node details')).filter(e=>e.querySelector(':scope > summary')?.textContent==='Extracted member text')[${index}].querySelector(':scope > summary')`);
    }
    const stats = await browser.evaluate(`Object.fromEntries(Array.from(document.querySelectorAll('[aria-label="Archive inspection statistics"] dt')).map(dt=>[dt.textContent.trim().replace(/:$/,''),dt.nextElementSibling.textContent]))`);
    check(`${scenario.id}: actual inspected member count renders`, stats.Inspected === `${security.members_inspected_count ?? 'Unavailable'} / ${security.regular_file_members_count ?? 'Unavailable'}`);
    check(`${scenario.id}: actual extracted member count renders`, stats.Extracted === String(security.members_extracted_count ?? 'Unavailable'));
    for (const node of nodes) {
      const text = node.extracted_text || node.content_extraction?.extracted_text || node.content_extraction?.text;
      if (text?.trim()) {
        check(`${scenario.id}: saved member text ${node.filename} renders exactly`, await browser.evaluate(`Array.from(document.querySelectorAll('pre[aria-label]')).some(e=>e.getAttribute('aria-label')===${JSON.stringify(`Extracted text from ${node.filename}`)}&&e.textContent===${JSON.stringify(text)})`));
      }
      const coverage = node.content_extraction_details?.coverage_notes || [];
      for (const note of coverage) check(`${scenario.id}: member coverage note remains available`, await browser.evaluate(`document.querySelector('.report-technical-section').textContent.includes(${JSON.stringify(note)})`));
      const findings = node.cross_verification?.normalized_evidence || node.normalized_findings;
      if (Array.isArray(findings)) check(`${scenario.id}: canonical member finding count ${node.filename}`, await browser.evaluate(`Array.from(document.querySelectorAll('[aria-label]')).filter(e=>e.getAttribute('aria-label')===${JSON.stringify(`Saved inspection of ${node.filename}`)}).some(e=>e.querySelector('[aria-label="Saved member findings"] > p')?.textContent.startsWith(${JSON.stringify(`${new Set(findings.map(item => item.id)).size} canonical finding`)}))`));
    }
    if (scenario.id === 'original') {
      assert.equal(nodes.length, 1);
      assert.equal(security.archive_entry_count, 1);
      assert.equal(security.members_inspected_count, 1);
      assert.equal(nodes[0].category, 'pdf');
      assert.equal(nodes[0].content_extraction.status, 'extracted');
      assert.ok(nodes[0].extracted_text.length > 1000);
      check('Original RAR displays actual PDF extraction status', await browser.evaluate(`document.querySelector('.report-file-node-body').textContent.includes('Text extraction status:')&&document.querySelector('.report-file-node-body').textContent.includes('Extracted')`));
    }
    for (const width of [1280, 390]) {
      await viewport(width);
      const geometry = await browser.evaluate(`(()=>{const e=document.querySelector('.report-details');return {document:document.documentElement.scrollWidth<=innerWidth+1,report:e.scrollWidth<=e.clientWidth+1}})()`);
      check(`${scenario.id}: no horizontal overflow at ${width}px`, geometry.document && geometry.report);
      await browser.screenshot(resolve(artifacts, `browser-${scenario.id}-${width}.png`));
    }
    await viewport(1280);
    await click(`Array.from(document.querySelectorAll('.report-detail-actions button')).find(e=>e.textContent==='Download printable report')`);
    const filename = `securechat-report-${report.report_id}.html`;
    const downloadDeadline = Date.now() + 15000;
    while (!(await readdir(downloads)).includes(filename) && Date.now() < downloadDeadline) await sleep(100);
    const exported = await readFile(resolve(downloads, filename), 'utf8');
    check(`${scenario.id}: printable report downloads from actual UI`, exported.includes(escaped(scenario.filename)));
    check(`${scenario.id}: downloaded report retains final assessment`, exported.includes(escaped(analysis.threat_assessment.outcome)));
    for (const node of nodes) if (node.extracted_text?.trim()) check(`${scenario.id}: downloaded member text ${node.filename} is exact and escaped`, exported.includes(escaped(node.extracted_text)));
    results.push({ id: scenario.id, passed: true, report_id: report.report_id, message_id: report.message_id,
      analysis_id: report.analysis_id, parent_filename: scenario.filename, member_count: nodes.length,
      inspected: security.members_inspected_count, extracted: security.members_extracted_count,
      outcome: analysis.threat_assessment.outcome, model_status: analysis.model_verification_status,
      member_texts: nodes.filter(node => node.extracted_text).map(node => ({ filename: node.filename, characters: node.extracted_text.length, sha256: hash(node.extracted_text) })) });
    await save({ completed: results.length, expected: expectedIds.length });
    console.log(JSON.stringify({ id: scenario.id, passed: true, assertions: checks.length }));
  }
  assert.equal(results.length, expectedIds.length, 'All actual-model saved scenarios were rendered');
  const exceptions = browser.events.filter(event => event.method === 'Runtime.exceptionThrown');
  const errors = browser.events.filter(event => event.method === 'Network.responseReceived' && event.params.response.status >= 400);
  check('No uncaught browser exceptions', exceptions.length === 0);
  check('No failing HTTP responses', errors.length === 0);
  check('Reading saved report details never submits new analysis', !browser.events.some(event => event.method === 'Network.requestWillBeSent' && event.params.request.method === 'POST'));
  await save({ completed: results.length, expected: expectedIds.length, passed: true, uncaught_exceptions: exceptions.length, failing_http_responses: errors.length });
} catch (error) {
  await save({ passed: false, error: error.message });
  await browser.screenshot(resolve(artifacts, 'browser-failure.png')).catch(() => {});
  await writeFile(resolve(artifacts, 'browser-failure-body.txt'), await browser.evaluate('document.body.innerText').catch(() => 'Unavailable'));
  throw error;
} finally { browser.close(); }
