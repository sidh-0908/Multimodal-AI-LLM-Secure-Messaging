import assert from 'node:assert/strict';
import {readFile,writeFile,mkdir,readdir} from 'node:fs/promises';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
import {Browser} from './cdp.mjs';

const root=resolve(import.meta.dirname,'../..');
const artifacts=resolve(root,'.validation-complete-e2e/live');
const origin='http://127.0.0.1:5183';
const apiOrigin='http://127.0.0.1:8013';
const password='BrowserSynthetic2026!';
const suffix=Date.now();
const username=`e2e_browser_${suffix}`;
const checks=[];
const measurements=[];
const browser=await Browser.connect();
const evaluate=expression=>browser.evaluate(expression);
const wait=(expression,timeout)=>browser.wait(expression,timeout);
const check=(name,value)=>{assert.ok(value,name);checks.push(name);console.log(JSON.stringify({passed:name}));};
const diagnosticUrl=value=>{try{const url=new URL(value);url.username='';url.password='';for(const key of url.searchParams.keys()){if(/token|secret|password|auth|session/i.test(key))url.searchParams.set(key,'[redacted]');}return url.href;}catch{return '[invalid URL]';}};
const networkDiagnostics=()=>{
 const requests=new Map(browser.events.filter(event=>event.method==='Network.requestWillBeSent').map(event=>[event.params.requestId,event.params]));
 const describeRequest=requestId=>{const request=requests.get(requestId);return {requestId,method:request?.request.method,url:diagnosticUrl(request?.request.url),documentUrl:diagnosticUrl(request?.documentURL),timestamp:request?.timestamp,initiator:request?.initiator.type,authenticated:!!request&&Object.keys(request.request.headers).some(key=>key.toLowerCase()==='authorization')};};
 return {
   httpErrors:browser.events.filter(event=>event.method==='Network.responseReceived'&&event.params.response.status>=400).map(event=>({...describeRequest(event.params.requestId),url:diagnosticUrl(event.params.response.url),status:event.params.response.status,statusText:event.params.response.statusText,responseTimestamp:event.params.timestamp})),
   failedRequests:browser.events.filter(event=>event.method==='Network.loadingFailed'&&!event.params.canceled).map(event=>({...describeRequest(event.params.requestId),error:event.params.errorText,type:event.params.type,canceled:event.params.canceled})),
   logErrors:browser.events.filter(event=>event.method==='Log.entryAdded'&&event.params.entry.level==='error').map(event=>({source:event.params.entry.source,level:event.params.entry.level,url:diagnosticUrl(event.params.entry.url),lineNumber:event.params.entry.lineNumber})),
 };
};
const click=selector=>evaluate(`(()=>{const element=document.querySelector(${JSON.stringify(selector)});if(!element)throw new Error('Missing '+${JSON.stringify(selector)});element.click()})()`);
const button=label=>evaluate(`(()=>{const element=[...document.querySelectorAll('button')].find(item=>item.textContent.trim()===${JSON.stringify(label)});if(!element)throw new Error('Missing button '+${JSON.stringify(label)});element.click()})()`);
const input=(selector,value)=>evaluate(`(()=>{const element=document.querySelector(${JSON.stringify(selector)});Object.getOwnPropertyDescriptor(element.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:element.tagName==='SELECT'?HTMLSelectElement.prototype:HTMLInputElement.prototype,'value').set.call(element,${JSON.stringify(value)});element.dispatchEvent(new Event(element.tagName==='SELECT'?'change':'input',{bubbles:true}));})()`);
const navigate=async path=>{await browser.send('Page.navigate',{url:origin+path});await wait(`location.pathname===${JSON.stringify(path)}&&!!document.querySelector('.securechat-main-layout')`);};
const api=async(path,options={},token=null)=>{
 const started=performance.now();
 const response=await fetch(apiOrigin+path,{...options,headers:{'Content-Type':'application/json',...(token?{Authorization:`Bearer ${token}`}:{})}});
 const body=await response.json();measurements.push({api:path,method:options.method||'GET',status:response.status,ms:performance.now()-started});
 assert.ok(response.ok,`${path} ${response.status}: ${JSON.stringify(body)}`);return body;
};
const post=(path,body,token)=>api(path,{method:'POST',body:JSON.stringify(body)},token);
const viewport=async width=>{await browser.send('Emulation.setDeviceMetricsOverride',{width,height:900,deviceScaleFactor:1,mobile:false});await new Promise(resolve=>setTimeout(resolve,150));};
const downloads=resolve(artifacts,`browser-downloads-${suffix}`);
await mkdir(downloads,{recursive:true});
await browser.send('Browser.setDownloadBehavior',{behavior:'allow',downloadPath:downloads,eventsEnabled:true});
await browser.send('Network.setBlockedURLs',{urls:['http://127.0.0.1:8000/*','http://localhost:8000/*']});
const waitDownload=async filename=>{const started=Date.now();while(Date.now()-started<15000){if((await readdir(downloads)).includes(filename))return readFile(resolve(downloads,filename));await new Promise(resolve=>setTimeout(resolve,150));}throw new Error(`Missing download ${filename}`);};
const waitReportQuery=async(search,filter,eventStart)=>{
 const started=Date.now();
 while(Date.now()-started<30000){
   const events=browser.events.slice(eventStart);
   const request=events.find(event=>{
     if(event.method!=='Network.requestWillBeSent'||event.params.request.method!=='GET')return false;
     const url=new URL(event.params.request.url);
     return url.origin===apiOrigin&&url.pathname==='/reports'&&url.searchParams.get('view')==='summary'&&(url.searchParams.get('search')||'')===search&&url.searchParams.get('filter')===filter;
   });
   if(request&&events.some(event=>event.method==='Network.loadingFinished'&&event.params.requestId===request.params.requestId)){
     const response=events.find(event=>event.method==='Network.responseReceived'&&event.params.requestId===request.params.requestId);
     assert.equal(response?.params.response.status,200,'Requested report query must succeed');
     const body=await browser.send('Network.getResponseBody',{requestId:request.params.requestId});
     const page=JSON.parse(body.base64Encoded?Buffer.from(body.body,'base64').toString():body.body);
     assert.ok(page.reports.length>0,'Expected report query must return persisted rows');
     const ids=page.reports.map(report=>String(report.report_id)).sort();
     await wait(`!document.querySelector('.reports-skeleton,.reports-error')&&JSON.stringify([...document.querySelectorAll('.reports-card[data-report-id]')].map(card=>card.dataset.reportId).sort())===${JSON.stringify(JSON.stringify(ids))}`);
     return;
   }
   await new Promise(resolve=>setTimeout(resolve,100));
 }
 throw new Error(`Timed out waiting for report query search=${search} filter=${filter}`);
};
const escape=()=>evaluate(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))`);
let session;
try{
 // Reused profiles can contain a token signed by a previous isolated API.
 // Clear it before mounting providers that immediately request account data.
 await browser.send('Page.navigate',{url:'about:blank'});
 await wait(`location.href==='about:blank'&&document.readyState==='complete'`);
 await browser.send('Storage.clearDataForOrigin',{origin,storageTypes:'local_storage'});
 browser.events.length=0;
 await viewport(1280);
 const cold=performance.now();
 await browser.send('Page.navigate',{url:origin+'/register'});
 await wait(`!!document.querySelector('input[autocomplete="name"]')`);
 measurements.push({name:'cold registration interactive',ms:performance.now()-cold});
 await input('input[autocomplete="name"]','Browser QA Recipient');
 await input('input[autocomplete="username"]',username);
 await input('input[autocomplete="new-password"]','seven77');
 await input('input[placeholder="Re-enter your password"]','seven77');
 let eventStart=browser.events.length;
 await click('button[type="submit"]');
 await wait(`document.body.textContent.includes('at least 8')`);
 check('Registration rejects seven-character password before API request',!browser.events.slice(eventStart).some(event=>event.method==='Network.requestWillBeSent'&&event.params.request.url===apiOrigin+'/register'));
 await input('input[autocomplete="new-password"]','x'.repeat(73));
 await input('input[placeholder="Re-enter your password"]','x'.repeat(73));
 await click('button[type="submit"]');
 await wait(`document.body.textContent.includes('72')`);
 check('Registration rejects password exceeding bcrypt byte boundary',true);
 await input('input[autocomplete="new-password"]',password);
 await input('input[placeholder="Re-enter your password"]','Mismatch');
 await click('button[type="submit"]');
 await wait(`document.body.textContent.includes('Passwords do not match')`);
 check('Registration validates confirmation',true);
 await input('input[placeholder="Re-enter your password"]',password);
 eventStart=browser.events.length;
 await evaluate(`document.querySelector('form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}));document.querySelector('form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))`);
 await wait(`location.pathname==='/login'&&!!document.querySelector('input[autocomplete="username"]')`);
 check('Real UI registration succeeds with exactly one request',browser.events.slice(eventStart).filter(event=>event.method==='Network.requestWillBeSent'&&event.params.request.method==='POST'&&event.params.request.url===apiOrigin+'/register').length===1);
 await click('button[type="submit"]');
 await wait(`document.body.textContent.includes('Please enter both')`);
 check('Login validates empty credentials locally',true);
 await input('input[autocomplete="username"]',username);
 await input('input[autocomplete="current-password"]',password);
 eventStart=browser.events.length;
 await evaluate(`document.querySelector('form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}));document.querySelector('form').dispatchEvent(new Event('submit',{bubbles:true,cancelable:true}))`);
 await wait(`location.pathname==='/chats'&&!!document.querySelector('.securechat-main-layout')`);
 await wait(`!!document.querySelector('.sidebar-health.is-connected')`);
 check('Real UI login and single submission',browser.events.slice(eventStart).filter(event=>event.method==='Network.requestWillBeSent'&&event.params.request.method==='POST'&&event.params.request.url===apiOrigin+'/login').length===1);
 const token=await evaluate(`localStorage.getItem('securechat_token')`);
 const user=await evaluate(`JSON.parse(localStorage.getItem('securechat_user'))`);
 check('Authenticated profile uses persisted numeric account ID',Number.isSafeInteger(user.user_id)&&!!token);
 const friendUsername=`e2e_friend_${suffix}`;
 await post('/register',{username:friendUsername,name:'Browser QA Friend',password});
 const friend=await post('/login',{username:friendUsername,password});
 await post('/contacts/add',{user_id:friend.user_id,contact_user_id:user.user_id},friend.access_token);
 session={user,token,friend,password,username};
 await writeFile(resolve(artifacts,'browser-session.json'),JSON.stringify(session,null,2));
 for(const path of ['/unknown','/contacts','/security','/reports','/settings','/chats']){
   const timeOrigin=await evaluate('performance.timeOrigin');const started=performance.now();
   await click(`.sidebar-nav-link[href="${path}"]`);
   await wait(`location.pathname===${JSON.stringify(path)}&&document.querySelector('.sidebar-nav-link.is-active')?.getAttribute('href')===${JSON.stringify(path)}`);
   measurements.push({name:`navigation ${path}`,ms:performance.now()-started});
   check(`Navigation ${path} renders without full reload`,timeOrigin===await evaluate('performance.timeOrigin')&&!await evaluate(`!!document.querySelector('vite-error-overlay')`));
 }
 await navigate('/contacts');await wait(`!!document.querySelector('#contact-user-id')&&!document.querySelector('[aria-label="Loading contacts"]')`);
 for(const [value,expected] of [['abc','valid numeric'],[String(user.user_id),'cannot add yourself']]){
   await input('#contact-user-id',value);await click('.contacts-add-panel button[type="submit"]');await wait(`document.querySelector('#contact-add-error')?.textContent.includes(${JSON.stringify(expected)})`);check(`Contact validation ${value===String(user.user_id)?'self':'nonnumeric'}`,true);
 }
 await input('#contact-user-id',String(friend.user_id));await click('.contacts-add-panel button[type="submit"]');
 await wait(`!!document.querySelector('[data-contact-id="${friend.user_id}"]')`);check('Add contact through UI persists',true);
 await input('#contact-user-id',String(friend.user_id));await click('.contacts-add-panel button[type="submit"]');await wait(`document.querySelector('#contact-add-error')?.textContent.includes('already')`);check('Duplicate contact prevented locally',true);
 await input('[aria-label="Search contacts"]','does-not-exist');await wait(`!document.querySelector('[data-contact-id]')&&document.body.textContent.includes('No contacts match')`);check('Contact search excludes nonmatches',true);
 await click('[aria-label="Clear contact search"]');await wait(`!!document.querySelector('[data-contact-id="${friend.user_id}"]')`);
 await input('[aria-label="Sort contacts"]','id');check('Contact sort control works',await evaluate(`document.querySelector('[aria-label="Sort contacts"]').value==='id'`));
 await click('[aria-label="Refresh contacts"]');await wait(`!document.querySelector('[aria-label="Refresh contacts"]').disabled`);check('Contact refresh completes',true);
 await click(`[data-contact-id="${friend.user_id}"] .contact-message-button`);
 await wait(`location.pathname.startsWith('/chats/')&&!!document.querySelector('textarea[aria-label="Message"]')&&!document.querySelector('textarea[aria-label="Message"]').disabled`);
 const chatId=Number((await evaluate('location.pathname')).split('/').pop());session.chat_id=chatId;
 await click('[aria-label="Add emoji"]');await wait(`!!document.querySelector('#composer-emoji-picker')`);
 await click('#composer-emoji-picker button');await wait(`!document.querySelector('#composer-emoji-picker')&&document.querySelector('textarea[aria-label="Message"]').value.length>0`);check('Emoji picker inserts and closes',true);
 const sentText=`Browser contact message ${suffix}`;
 await input('textarea[aria-label="Message"]',sentText);eventStart=browser.events.length;
 await click('[aria-label="Send message"]');await wait(`document.querySelector('.chat-timeline')?.textContent.includes(${JSON.stringify(sentText)})&&document.querySelector('textarea[aria-label="Message"]').value===''`);
 check('Composer sends and clears once',browser.events.slice(eventStart).filter(event=>event.method==='Network.requestWillBeSent'&&event.params.request.url===apiOrigin+'/messages/send'&&event.params.request.method==='POST').length===1);
 const received=await api(`/messages/${chatId}`,{},friend.access_token);check('Saved contact receives exact persisted message',received.messages.some(message=>message.message_text===sentText));
 const jobs=await api(`/chats/${chatId}/analysis-jobs`,{},friend.access_token);check('Saved-contact policy does not create analysis jobs',jobs.jobs.length===0);
 await post('/messages/send',{chat_id:chatId,sender_id:friend.user_id,recipient_id:user.user_id,message_text:`Received reply ${suffix}`},friend.access_token);
 await wait(`document.querySelector('.chat-timeline')?.textContent.includes('Received reply ${suffix}')`,20000);check('Incoming contact reply appears through polling',true);
 await click('[aria-label="Search messages"]');await input('[aria-label="Search message text or filenames"]',sentText);await wait(`document.querySelector('.chat-search-bar')?.textContent.includes('1')`);check('Conversation search finds sent text',true);await click('[aria-label="Close message search"]');
 const fixturePath=resolve(root,'.validation-complete-e2e/files/fixtures/safe.txt');
 const dom=await browser.send('DOM.getDocument');const fileInput=await browser.send('DOM.querySelector',{nodeId:dom.root.nodeId,selector:'.message-composer input[type="file"]'});
 await browser.send('DOM.setFileInputFiles',{nodeId:fileInput.nodeId,files:[fixturePath]});
 await wait(`document.querySelector('.chat-timeline')?.textContent.includes('safe.txt')`,20000);check('Real composer file upload reaches message timeline',true);
 await click('[aria-label="Download safe.txt"]');const downloaded=await waitDownload('safe.txt');check('Authenticated browser attachment download matches source',createHash('sha256').update(downloaded).digest('hex')===createHash('sha256').update(await readFile(fixturePath)).digest('hex'));
 await browser.send('Page.reload');await wait(`document.querySelector('.chat-timeline')?.textContent.includes(${JSON.stringify(sentText)})&&document.querySelector('.chat-timeline')?.textContent.includes('safe.txt')`);check('Message and attachment survive full reload',true);
 await navigate('/chats');await wait(`!!document.querySelector('[data-chat-id="${chatId}"]')`);await input('[aria-label="Search conversations"]','does-not-exist');await wait(`!document.querySelector('[data-chat-id]')`);check('Conversation search excludes nonmatches',true);await click('[aria-label="Clear conversation search"]');
 await navigate('/settings');await wait(`!!document.querySelector('[data-setting="notifications"] [role="switch"]:not(:disabled)')`);
 for(const setting of ['notifications','darkMode']){
   const selector=`[data-setting="${setting==='darkMode'?'dark-mode':setting}"] [role="switch"]`;
   const actual=setting==='darkMode'?'[data-setting="darkMode"] [role="switch"]':selector;
   const found=await evaluate(`!!document.querySelector(${JSON.stringify(actual)})`);
   const selected=found?actual:selector;
   const prior=await evaluate(`document.querySelector(${JSON.stringify(selected)}).getAttribute('aria-checked')`);
   await click(selected);await wait(`document.querySelector(${JSON.stringify(selected)}).getAttribute('aria-checked')!==${JSON.stringify(prior)}&&document.querySelector(${JSON.stringify(selected)}).getAttribute('aria-busy')==='false'`);
   await browser.send('Page.reload');await wait(`document.querySelector(${JSON.stringify(selected)})?.getAttribute('aria-checked')===${JSON.stringify(prior==='true'?'false':'true')}&&!document.querySelector(${JSON.stringify(selected)}).disabled`);check(`${setting} preference persists to API and reload`,true);
   await click(selected);await wait(`document.querySelector(${JSON.stringify(selected)}).getAttribute('aria-busy')==='false'`);
 }
 check('Saved-contact scanning is visibly unavailable',await evaluate(`document.querySelector('[data-setting="savedContactAnalysis"] [role="switch"]')?.disabled===true`));
 const detailButton=await evaluate(`[...document.querySelectorAll('[data-setting="notifications"] button')].find(item=>item.getAttribute('role')!=='switch')?.getAttribute('aria-label')`);
 if(detailButton){await click(`[aria-label="${detailButton}"]`);await wait(`!!document.querySelector('[role="dialog"]')`);await escape();await wait(`!document.querySelector('[role="dialog"]')`);check('Settings information modal closes with Escape',true);}
 await navigate('/security');await wait(`!!document.querySelector('[aria-label="Refresh Security Center data and backend health"]')`);await click('[aria-label="Refresh Security Center data and backend health"]');await wait(`!document.querySelector('[aria-label="Refresh Security Center data and backend health"]').disabled`);check('Security Center refresh completes against backend',true);
 for(const width of [320,390,768,1280]){await viewport(width);check(`Security Center fits ${width}px`,await evaluate(`document.documentElement.scrollWidth<=innerWidth+1`));await browser.screenshot(resolve(artifacts,`security-${width}.png`));}
 await viewport(390);await click('[aria-label="Open navigation"]');await wait(`document.querySelector('.sidebar-nav-link[href="/reports"]')?.getClientRects().length>0`);await click('.sidebar-nav-link[href="/reports"]');await wait(`location.pathname==='/reports'&&document.querySelector('[aria-label="Open navigation"]')?.getAttribute('aria-expanded')==='false'`);check('Mobile navigation opens, routes and closes',true);await viewport(1280);
 // Inspect fresh real-model results generated by the separate HTTP matrix.
 const matrix=JSON.parse(await readFile(resolve(artifacts,'matrix-session.json'),'utf8'));
 await click('.sidebar-logout');await wait(`location.pathname==='/login'`);
 const matrixUsername=matrix.recipient.username||`e2e_matrix_recipient_${matrix.sender.username?.split('_').pop()}`;
 // Login response exposes username; retain it explicitly in live_matrix for reruns.
 assert.ok(matrixUsername&&!matrixUsername.includes('undefined'),'Matrix username available');
 await input('input[autocomplete="username"]',matrixUsername);await input('input[autocomplete="current-password"]',matrix.password);await click('button[type="submit"]');await wait(`location.pathname==='/chats'`);
 await navigate(`/unknown/${matrix.chat_id}`);await wait(`!!document.querySelector('.analysis-result-card[aria-busy="false"]')`,30000);
 check('Unknown section loads fresh persisted receiver analysis',true);
 await navigate('/unknown');await wait(`!!document.querySelector('[data-chat-id="${matrix.chat_id}"]')`);
 await input('[aria-label="Search unknown senders or messages"]','does-not-exist');await wait(`!document.querySelector('[data-chat-id]')`);check('Unknown sender search excludes nonmatches',true);await click('[aria-label="Clear conversation search"]');
 await click(`[data-chat-id="${matrix.chat_id}"] button[aria-label^="Inspect latest"]`);await wait(`!!document.querySelector('[role="dialog"]')`);check('Unknown received-item inspection modal opens',true);await escape();await wait(`!document.querySelector('[role="dialog"]')`);check('Unknown item modal closes with Escape',true);
 await navigate('/reports');await wait(`!!document.querySelector('.reports-card-open')`);
 eventStart=browser.events.length;await input('[aria-label="Search reports"]','safe.pdf');await waitReportQuery('safe.pdf','all',eventStart);check('Report filename search returns persisted matching rows',await evaluate(`[...document.querySelectorAll('.reports-card[data-report-id]')].every(card=>card.querySelector('.reports-file')?.textContent.includes('safe.pdf'))`));
 eventStart=browser.events.length;await input('[aria-label="Filter reports"]','safe');await waitReportQuery('safe.pdf','safe',eventStart);check('Report safe filter retains safe result',await evaluate(`[...document.querySelectorAll('.reports-card[data-report-id]')].every(card=>card.querySelector('.reports-outcome')?.textContent==='No Threat Detected')`));
 await click('.reports-card-open');await wait(`!!document.querySelector('[aria-label="Final analysis result"]')`);check('Saved full report agrees with safe result',await evaluate(`document.querySelector('[aria-label="Final analysis result"]').textContent.includes('No Threat Detected')`));
 const reportId=Number((await evaluate('location.pathname')).split('/').pop());
 await button('Download printable report');const reportHtml=(await waitDownload(`securechat-report-${reportId}.html`)).toString();check('Printable report downloads actual saved outcome',reportHtml.includes('No Threat Detected')&&reportHtml.includes('@media print'));
 const printed=Buffer.from((await browser.send('Page.printToPDF',{printBackground:true})).data,'base64');
 check('Current report can be rendered by Chrome print engine',printed.subarray(0,5).toString()==='%PDF-'&&printed.length>1000);await writeFile(resolve(artifacts,'browser-printed-report.pdf'),printed);
 for(const width of [320,390,768,1280]){await viewport(width);check(`Report modal fits ${width}px`,await evaluate(`document.documentElement.scrollWidth<=innerWidth+1&&document.querySelector('.reports-dialog-content').scrollWidth<=document.querySelector('.reports-dialog-content').clientWidth+1`));await browser.screenshot(resolve(artifacts,`report-${width}.png`));}
 await viewport(1280);await escape();await wait(`!document.querySelector('[role="dialog"]')`);check('Report modal closes with Escape and route updates',await evaluate(`location.pathname==='/reports'`));
 eventStart=browser.events.length;await input('[aria-label="Search reports"]','');await input('[aria-label="Filter reports"]','all');await waitReportQuery('','all',eventStart);check('Cleared report search and filter finish before logout',true);
 await writeFile(resolve(artifacts,'browser-session.json'),JSON.stringify(session,null,2));
 await click('.sidebar-logout');await wait(`location.pathname==='/login'`);check('Logout clears authentication',await evaluate(`!localStorage.getItem('securechat_token')&&!localStorage.getItem('securechat_user')`));
 await browser.send('Page.navigate',{url:origin+'/reports'});await wait(`location.pathname==='/login'&&!!document.querySelector('input[autocomplete="username"]')`);check('Protected UI rejects logged-out report access',true);
 const exceptions=browser.events.filter(event=>event.method==='Runtime.exceptionThrown');
 const errors=browser.events.filter(event=>event.method==='Runtime.consoleAPICalled'&&event.params.type==='error');
 const httpErrors=browser.events.filter(event=>event.method==='Network.responseReceived'&&event.params.response.status>=400);
 const failedRequests=browser.events.filter(event=>event.method==='Network.loadingFailed'&&!event.params.canceled);
 const logErrors=browser.events.filter(event=>event.method==='Log.entryAdded'&&event.params.entry.level==='error');
 check('No uncaught browser exceptions',exceptions.length===0);check('No browser console errors',errors.length===0);check('No failing browser HTTP responses',httpErrors.length===0);
 check('No uncancelled failed network requests',failedRequests.length===0);check('No browser error log entries',logErrors.length===0);
 check('Browser uses isolated API only',!browser.events.some(event=>event.method==='Network.requestWillBeSent'&&/^http:\/\/(127\.0\.0\.1|localhost):8000\//.test(event.params.request.url)));
 await writeFile(resolve(artifacts,'browser-results.json'),JSON.stringify({date:'2026-10-31',passed:checks.length,checks,measurements,exceptions,errors,httpErrors,failedRequests,logErrors},null,2));
 console.log(JSON.stringify({passed:checks.length}));
}catch(error){
 await browser.screenshot(resolve(artifacts,'browser-failure.png')).catch(()=>{});
 await writeFile(resolve(artifacts,'browser-failure.json'),JSON.stringify({passed:checks.length,checks,measurements,error:error.stack,network:networkDiagnostics(),location:await evaluate('location.href').catch(()=>null),body:await evaluate('document.body.innerText').catch(()=>null)},null,2));
 console.error(error);process.exitCode=1;
}finally{browser.close();}
