import assert from 'node:assert/strict';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {createHash,randomUUID} from 'node:crypto';
import {resolve,extname} from 'node:path';

const root=resolve(import.meta.dirname,'../..');
const artifacts=resolve(root,'.validation-complete-e2e/live');
await mkdir(artifacts,{recursive:true});
const fixtures=JSON.parse(await readFile(resolve(root,'.validation-complete-e2e/files/fixture-manifest.json'),'utf8'));
const origin='http://127.0.0.1:8013';
const password='SyntheticE2E2026!';
const results=[];
const timings=[];
const api=async(path,options={},token=null)=>{
  const start=performance.now();
  const response=await fetch(origin+path,{...options,signal:AbortSignal.timeout(15000),headers:{...(options.body instanceof FormData?{}:{'Content-Type':'application/json'}),...(token?{Authorization:`Bearer ${token}`}:{})}});
  const body=await response.json();
  timings.push({path,method:options.method||'GET',status:response.status,ms:performance.now()-start});
  assert.ok(response.ok,`${path} HTTP ${response.status}: ${JSON.stringify(body)}`);
  return body;
};
const post=(path,body,token)=>api(path,{method:'POST',body:JSON.stringify(body)},token);
const sessionPath=resolve(artifacts,'matrix-session.json');
let session;
try{session=JSON.parse(await readFile(sessionPath,'utf8'));}
catch{
  const suffix=Date.now();
  const users=[];
  for(const role of ['recipient','sender','outsider']){
    const username=`e2e_matrix_${role}_${suffix}`;
    await post('/register',{name:`Matrix ${role}`,username,password});
    users.push(await post('/login',{username,password}));
  }
  const [recipient,sender,outsider]=users;
  const chat=await post('/chats/create',{user1_id:sender.user_id,user2_id:recipient.user_id},sender.access_token);
  await api('/settings/security',{method:'PATCH',body:JSON.stringify({ai_protection_enabled:true,unknown_sender_scanning_enabled:true})},recipient.access_token);
  session={recipient,sender,outsider,chat_id:chat.chat_id,password};
  await writeFile(sessionPath,JSON.stringify(session,null,2));
}
// A restarted isolated API has a fresh signing key; obtain actual new sessions.
for(const role of ['recipient','sender','outsider']){
  session[role]=await post('/login',{username:session[role].username,password:session.password});
}
await writeFile(sessionPath,JSON.stringify(session,null,2));
const mime={'.pdf':'application/pdf','.txt':'text/plain','.doc':'application/msword','.docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document','.odt':'application/vnd.oasis.opendocument.text','.rtf':'application/rtf','.xls':'application/vnd.ms-excel','.xlsx':'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','.csv':'text/csv','.ppt':'application/vnd.ms-powerpoint','.pptx':'application/vnd.openxmlformats-officedocument.presentationml.presentation','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.log':'text/plain','.zip':'application/zip'};
const reportPath=resolve(artifacts,'live-matrix-results.json');
let previous=[];
try{previous=JSON.parse(await readFile(reportPath,'utf8')).results||[];}catch{}
results.push(...previous.filter(result=>result.passed&&fixtures.some(fixture=>fixture.filename===result.filename&&fixture.sha256===result.sha256)));
for(const fixture of fixtures){
  if(results.some(result=>result.filename===fixture.filename&&result.sha256===fixture.sha256))continue;
  const started=performance.now();
  let entry={filename:fixture.filename,kind:fixture.kind,sha256:fixture.sha256,passed:false};
  try{
    const bytes=await readFile(fixture.path);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),fixture.sha256);
    const form=new FormData();
    for(const [key,value] of Object.entries({chat_id:session.chat_id,sender_id:session.sender.user_id,recipient_id:session.recipient.user_id,client_message_id:randomUUID()}))form.set(key,String(value));
    form.set('file',new Blob([bytes],{type:mime[extname(fixture.filename)]}),fixture.filename);
    const existing=await api(`/messages/${session.chat_id}`,{},session.recipient.access_token);
    let savedMessage;
    for(const candidate of existing.messages.filter(message=>message.attachment_name===fixture.filename).reverse()){
      const prior=await fetch(`${origin}/attachments/${encodeURIComponent(candidate.attachment_path)}`,{headers:{Authorization:`Bearer ${session.recipient.access_token}`}});
      if(prior.ok&&createHash('sha256').update(Buffer.from(await prior.arrayBuffer())).digest('hex')===fixture.sha256){savedMessage=candidate;break;}
    }
    const sent=savedMessage||await api('/messages/send-attachment',{method:'POST',body:form},session.sender.access_token);
    entry.message_id=sent.message_id;
    console.log(JSON.stringify({phase:'uploaded',filename:fixture.filename,message_id:sent.message_id}));
    let job;
    const deadline=Date.now()+660000;
    while(Date.now()<deadline){
      const snapshot=await api(`/chats/${session.chat_id}/analysis-jobs`,{},session.recipient.access_token);
      job=snapshot.jobs?.find(item=>item.message_id===sent.message_id);
      if(job&&!['queued','running'].includes(job.status))break;
      await new Promise(resolve=>setTimeout(resolve,1000));
    }
    assert.ok(job&&!['queued','running'].includes(job.status),'Analysis must reach terminal job state');
    const messages=await api(`/messages/${session.chat_id}`,{},session.recipient.access_token);
    const message=messages.messages.find(item=>item.message_id===sent.message_id);
    const analysis=message?.ai_analysis;
    assert.ok(analysis,'Actual receiver analysis persisted');
    const findings=analysis.cross_verification?.normalized_evidence||[];
    const reports=await api('/reports?include_analysis=true',{},session.recipient.access_token);
    const rows=Array.isArray(reports)?reports:reports.reports;
    const report=rows.find(row=>row.message_id===sent.message_id);
    assert.ok(report,'Actual receiver report persisted');
    const detail=await api(`/reports/${report.report_id}`,{},session.recipient.access_token);
    entry={...entry,job_status:job.status,analysis_status:analysis.analysis_status,model_status:analysis.model_verification_status,outcome:analysis.threat_assessment?.outcome,risk:analysis.threat_assessment?.risk_level,findings:findings.length,report_id:report.report_id,report_number:detail.report_number};
    await writeFile(resolve(artifacts,`matrix-${fixture.filename.replace(/\./g,'-')}.json`),JSON.stringify({job,message,report:detail},null,2));
    assert.equal(detail.recipient_id,session.recipient.user_id);
    assert.equal(detail.message_id,sent.message_id);
    assert.equal(detail.analysis_result.threat_assessment?.outcome,analysis.threat_assessment?.outcome);
    assert.deepEqual(detail.analysis_result.threat_assessment,analysis.threat_assessment,'Saved chat and report final assessment must agree');
    assert.equal(rows.filter(row=>row.message_id===sent.message_id).length,1,'Exactly one saved report per receiver message');
    assert.deepEqual(detail.analysis_result.cross_verification?.normalized_evidence,findings);
    assert.equal(analysis.model_verification_status,'verified','The actual local Ollama adapter must verify its result');
    if(fixture.kind==='safe'){
      assert.equal(findings.length,0,'Safe fixture must not invent deterministic findings');
      if(extname(fixture.filename)==='.log'){
        assert.ok(['No Threat Detected','Unable to Determine'].includes(analysis.threat_assessment?.outcome),'Routine historical logs cannot be cleared beyond supported event evidence');
      }else assert.equal(analysis.threat_assessment?.outcome,'No Threat Detected','Fully inspected benign fixture must not have an unsupported threat');
    }else{
      assert.ok(findings.length>0,'Suspicious fixture must retain supported deterministic findings');
      assert.equal(analysis.threat_assessment?.outcome,'Threat Detected','Supported synthetic credential request must survive final validation');
    }
    const denied=await fetch(`${origin}/reports/${report.report_id}`,{headers:{Authorization:`Bearer ${session.outsider.access_token}`}});
    assert.equal(denied.status,404,'Unrelated account cannot read saved report');
    const downloaded=await fetch(`${origin}/attachments/${encodeURIComponent(message.attachment_path)}`,{headers:{Authorization:`Bearer ${session.recipient.access_token}`}});
    assert.equal(downloaded.status,200);
    assert.equal(createHash('sha256').update(Buffer.from(await downloaded.arrayBuffer())).digest('hex'),fixture.sha256,'Authenticated download bytes must match uploaded bytes');
    assert.equal(createHash('sha256').update(await readFile(fixture.path)).digest('hex'),fixture.sha256,'Original synthetic input stays unchanged');
    entry={...entry,passed:true,job_status:job.status,analysis_status:analysis.analysis_status,model_status:analysis.model_verification_status,outcome:analysis.threat_assessment?.outcome,risk:analysis.threat_assessment?.risk_level,findings:findings.length,report_id:report.report_id,report_number:detail.report_number};
    await writeFile(resolve(artifacts,`matrix-${fixture.filename.replace(/\./g,'-')}.json`),JSON.stringify({job,message,report:detail},null,2));
  }catch(error){entry.error=error.stack;console.error(JSON.stringify({filename:fixture.filename,error:error.message}));}
  entry.seconds=(performance.now()-started)/1000;
  results.push(entry);
  await writeFile(reportPath,JSON.stringify({date:'2026-10-31',mode:'real HTTP upload, persistent worker, actual local qwen3:4b, no inference or API stubs',results,timings},null,2));
  console.log(JSON.stringify(entry));
}
const failed=results.filter(result=>!result.passed);
console.log(JSON.stringify({total:results.length,passed:results.length-failed.length,failed:failed.length}));
if(failed.length)process.exitCode=1;
