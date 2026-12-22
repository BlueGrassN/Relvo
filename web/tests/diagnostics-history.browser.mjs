// Production browser bundle with deterministic loopback control responses.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { entry, relay, exit, fixture, ingress } from './forwarding.fixture.mjs';

function operator() {
  const { api, routes, updates } = fixture();
  const workspace = api('/api/v1/auth/me', new URLSearchParams()).data.tenant_id;
  const route = {
    id:'c1111111-1111-4111-8111-111111111111', workspace_id:workspace, pinned_ingress_node_id:entry.id,
    config_revision:'rev-1', ingress_group_id:ingress.id, direction:'forward', protocol:'tcp', matcher_type:'port',
    matcher_value:'23456', listen_port_start:23456,listen_port_end:23456, lifecycle_state:'active',
    targets:[{host:'target.example',port:443,weight:1}], traffic_used_bytes:0, remark:'Diagnostic rule',
    inbound_proxy_protocol:'off', outbound_proxy_protocol:'off',
    hops:[{hop_index:0,node_id:relay.id,origin:'local',scheme:'wss',endpoint:'via.example:443/gateway'},
      {hop_index:1,node_id:exit.id,origin:'local',scheme:'tls',endpoint:'dest.example:8443'}],
  };
  routes.push(route);
  const base=(url,query,method,body)=>{
    if (url.endsWith('/status')) return { data:[entry,relay,exit].map(n=>({ node_id:n.id,route_id:route.id,
      applied_version:1,desired_version:1,config_revision:route.config_revision,state:'synced' })) };
    if (url.endsWith('/capabilities')) return {data:{capabilities:['routes.create','speedtest.run']}};
    const result=api(url,query,method,body);
    if (url.endsWith('/auth/me')) result.data.scopes.push('diag:run','speedtest:run');
    return result;
  };
  return {base,route,updates};
}
const element=s=>'document.querySelector('+JSON.stringify(s)+')';
const fill=(run,s,value)=>run('((el,value)=>{const select=el.tagName==="SELECT";'+
  'Object.getOwnPropertyDescriptor(select ? HTMLSelectElement.prototype : HTMLInputElement.prototype,"value").set.call(el,value);'+
  'el.dispatchEvent(new Event(select?"change":"input",{bubbles:true}));})('+element(s)+','+JSON.stringify(value)+')');

test('end-to-end transfers are one signed rule and have their own measurement label', async t=>{
  const {base, route}=operator();
  const calls=[];
  const {run,visit,click,wait}=await chrome(t,(url,query,method,text)=>{
    if (method==='POST' && url.includes('diag-throughput')) {
      const body=JSON.parse(text);
      calls.push({url,body});
      return {data:{task_id:body.task_id,seq:1,stage_state:'completed',completed:true,throughput_mbps:21,segments:[]}};
    }
    return base(url,query,method,text);
  });
  await visit('/diag','.net-switch button:has(.lucide-gauge)');
  await click('.net-switch button:has(.lucide-gauge)');
  await wait(element('#diag-mode'));
  await fill(run,'#diag-mode','path');
  await wait(element('#diag-endpoint')+'?.value.includes("→")');
  assert.equal(await run(element('#diag-endpoint')+'.value'),[entry,relay,exit].map(node=>node.name).join(' → '));
  await click('.net-test button[type=submit]:enabled');
  await wait(element('#diag-speed')+'?.innerText.includes("21")');
  assert.match(await run(element('.net-test-result')+'.innerText'),/End-to-end path/);
  assert.equal(calls.length,1);
  assert.equal(calls[0].url,'/api/v1/nodes/'+entry.id+'/diag-throughput-path');
  assert.deepEqual(calls[0].body,{task_id:calls[0].body.task_id,rule_id:route.id,
    protocol:'tcp',duration_secs:15,max_bytes:67108864,streams:1});
});

test('a directed link exposes measured latency, loss and chronological samples', async t=>{
  const {base}=operator();
  const {run,visit,click,wait}=await chrome(t,(url,...rest)=>{
    if (url.endsWith('/diag/links')) return {data:[{
      from_node_id:entry.id,to_node_id:relay.id,age_secs:1,latency_ms:6,packet_loss_pct:0,reachable:true,
      min_ms:6,avg_ms:10,max_ms:14,p95_ms:14,jitter_ms:8,loss_pct:33.33,samples:2,
      history:[{age_secs:16,latency_ms:14,packet_loss_pct:0},{age_secs:11,latency_ms:null,packet_loss_pct:100},
        {age_secs:1,latency_ms:6,packet_loss_pct:0}]}]};
    return base(url,...rest);
  });
  await visit('/dashboard','[data-observed-pair]');
  assert.equal(await run('document.querySelectorAll("[data-observed-pair]").length'),1);
  await click('[data-observed-pair]');
  await wait(element('[data-link-trend]')+'?.innerText.includes("33.33%")');
  assert.match(await run(element('[data-link-trend]')+'.innerText'),/P95[\s\S]*14 ms/);
  await click('[data-link-trend] summary');
  await wait('document.querySelectorAll("[data-link-trend] tbody tr").length===3');
  assert.match(await run(element('[data-link-trend] tbody tr:nth-child(2)')+'.innerText'),/Unreachable/);
  assert.equal(await run('!!document.querySelector(".ov-usage summary")'),true);
});

test('only explicit confirmation sends a zero override or group multiplier',async t=>{
  const {base,route,updates}=operator();
  route.hops=[];
  const groups=[];
  const {run,visit,click,wait}=await chrome(t,(url,q,method,body)=>{
    if(method==='POST' && url.endsWith('/node-groups')){
      groups.push(JSON.parse(body));
      return {data:{...ingress,...groups[0]}};
    }
    return base(url,q,method,body);
  });
  const edit='.rt-row-actions button:has(.lucide-pencil)';
  await visit('/routes',edit);
  await click(edit);
  await wait(element('dialog:modal')+'?.getAnimations().length===0');
  await wait(element('#wiz-multiplier'));
  await run('document.querySelectorAll("details:has(#wiz-multiplier)").forEach(d=>d.open=true)');
  await fill(run,'#wiz-multiplier','0');
  const save='dialog:modal .rt-rule-actions .rv-primary';
  const modal='dialog:modal[role=alertdialog]';
  await click(save);
  await wait(element(modal)+'?.getAnimations().length===0');
  assert.match(await run(element(modal)+'.innerText'),/FREE/);
  assert.equal(updates.length,0);
  await click(modal+' [data-initial-focus]');
  await wait('!'+element(modal));
  assert.equal(updates.length,0);
  await click(save);
  await wait(element(modal)+'?.getAnimations().length===0');
  await click(modal+' .rv-primary');
  await wait('!'+element('dialog:modal'));
  assert.equal(updates.length,1);
  assert.equal(updates[0].confirm_free_rate,true);
  assert.equal(updates[0].multiplier_override_bps,0);

  await visit('/nodes?tab=groups&create=1','#group-name');
  await wait(element('dialog:modal')+'?.getAnimations().length===0');
  await run('window.confirm=()=>{window.confirmed=true;return false;}');
  await fill(run,'#group-name','No charge');
  await fill(run,'#group-mult-bps','0');
  await click('button[form=group-editor]');
  await wait('window.confirmed');
  assert.equal(groups.length,0);
  await run('window.confirm=()=>true');
  await click('button[form=group-editor]');
  await wait('!'+element('#group-editor'));
  assert.equal(groups.length,1);
  assert.equal(groups[0].multiplier_bps,0);
  assert.equal(groups[0].confirm_free_rate,true);
});

test('matrix refresh distinguishes no samples, total loss and failed reads without synthesizing links',async t=>{
  const {base}=operator();
  const missing={from_node_id:relay.id,to_node_id:entry.id,age_secs:3,latency_ms:null,reachable:false,
    packet_loss_pct:100,min_ms:0,avg_ms:0,p95_ms:0,max_ms:0,loss_pct:100,jitter_ms:0,samples:1,
    history:[{age_secs:3,latency_ms:null,packet_loss_pct:100}]};
  const measured={...missing,from_node_id:entry.id,to_node_id:relay.id,age_secs:1,samples:3,
    min_ms:5,avg_ms:13,p95_ms:21,max_ms:21,jitter_ms:16,loss_pct:33.33,history:[
      {age_secs:91,latency_ms:5,packet_loss_pct:0},{age_secs:61,latency_ms:21,packet_loss_pct:0},
      {age_secs:1,latency_ms:null,packet_loss_pct:100}]};
  let reads=0,result={data:[]};
  const {visit,run,send,click,wait,width}=await chrome(t,(url,...rest)=>{
    if(url.endsWith('/diag/links')) {reads++;return result;}
    return base(url,...rest);
  });
  await send('Page.enable');
  await send('Page.addScriptToEvaluateOnNewDocument',{source:
    'window.EventSource=class extends EventTarget {constructor(){super();window.stream=this;} close(){}};'});
  await width(390,844);
  await visit('/diag','a[href$="/dashboard#node-latency"]');
  await click('a[href$="/dashboard#node-latency"]');
  const picker='[data-link-metric]';
  const retry='[data-refresh-links]:enabled';
  await wait(element('#node-latency [role=status]')+'?.innerText.includes("five minutes")');
  assert.equal(reads,1);
  result=undefined;
  await click(retry);
  await wait(element('#node-latency [role=alert]'));
  result={data:[missing,measured]};
  await click(retry);
  await wait('document.querySelectorAll("[data-observed-pair]").length===2');
  await click('[data-observed-pair]');
  await wait(element('[data-link-trend]'));
  const values=()=>run('[...document.querySelectorAll("[data-observed-pair]")].map(e=>e.innerText)');
  for (const [metric,expected] of Object.entries({min_ms:'5 ms',avg_ms:'13 ms',max_ms:'21 ms',
    p95_ms:'21 ms',jitter_ms:'16 ms',loss_pct:'33.33%'})) {
    await fill(run,picker,metric);
    assert.deepEqual(await values(),[expected,metric==='loss_pct'?'100%':'—']);
  }
  assert.equal(await run('document.documentElement.scrollWidth<=innerWidth'),true);
  await fill(run,picker,'latest');
  const progress={completed:true,throughput_mbps:125,segments:[
    {from_node_id:entry.id,to_label:relay.id,hop_index:0,latency_ms:0,packet_loss_pct:0,reachable:true}]};
  await run('window.stream.dispatchEvent(new MessageEvent("diag.progress",{data:'+JSON.stringify(JSON.stringify(progress))+'}))');
  assert.match((await values())[0],/^—/);
  result={data:[]};
  await wait(element('#node-latency [role=status]')+'?.innerText.includes("five minutes")');
  assert.equal(await run('!!document.querySelector("[data-link-trend]")'),false);
  assert.equal(reads,4);
});

test('matrix access stays with diagnostic operators in each dashboard skin', {timeout:60000}, async t=>{
  const {base}=operator();
  let mode='member', reads=0;
  const {visit,send,run,wait,width}=await chrome(t,(url,...rest)=>{
    if(url.endsWith('/diag/links')) {reads++;return {data:[]};}
    const response=base(url,...rest);
    if(url.endsWith('/auth/me')){
      if(mode==='member') Object.assign(response.data,{role:'user',scopes:['diag:run']});
      if(mode==='unscoped') response.data.scopes=[];
    }
    return response;
  });
  await width(390,844);
  await visit('/diag','.net-diag');
  assert.equal(await run('!!document.querySelector(\'a[href$="/dashboard#node-latency"]\')'),false);
  await visit('/dashboard#node-latency','.ov-page');
  assert.equal(await run('!!document.querySelector("#node-latency")'),false);
  mode='unscoped';
  await run('localStorage.setItem("relvo.skin","studio")');
  await visit('/dashboard?account=unscoped#node-latency','.st-overview');
  assert.equal(await run('!!document.querySelector("#node-latency")'),false);
  assert.equal(reads,0);
  mode='operator';
  await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
  for(const skin of ['studio','grid','coast','flux','orbit']){
    await run('localStorage.setItem("relvo.skin",'+JSON.stringify(skin)+')');
    await visit('/dashboard?theme='+skin+'#node-latency','#node-latency');
    assert.equal(await run('document.documentElement.dataset.relvoSkin'),skin);
    await wait(element('#node-latency [role=status]')+'?.innerText.includes("five minutes")');
    assert.equal(await run('document.documentElement.scrollWidth<=innerWidth'),true,skin);
  }
  assert.equal(reads,5);
});
