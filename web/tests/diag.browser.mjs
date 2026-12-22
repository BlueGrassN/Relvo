import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';

const id = n => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const workspace = id(4);
const nodes = ['Alpha', 'Beta', 'Gamma'].map((name,i) => ({
  id: id(i+1), name, status: 'online', origin: 'local',
  tunnel_endpoint: { addr: 'wrong.example.com', port: 21000 },
}));
const path = {
  id: id(5), workspace_id: workspace, pinned_ingress_node_id: id(1),
  direction: 'forward', protocol: 'tcp', targets: [{host:'example.test',port:443}], lifecycle_state:'active',
  hops: [{hop_index:0,node_id:id(2),scheme:'tls',origin:'local',endpoint:'edge.example.test:22000'}],
};
const alternate = {
  ...path, id: id(7), hops: [{ ...path.hops[0], scheme: 'wss', endpoint: 'other.example.test:22001' }],
};
const page = items => ({data:{items,total:items.length,page:1,per_page:200}});
const receipt = (req,code) => ({data:{
  task_id:req.task_id,seq:1,stage_state:'failed',completed:true,throughput_mbps:0,segments:[],
  error:{code,message:'detail',params:{}},
}});

test('segment and reachability results distinguish handshake and DNS times from total latency', async t => {
  const { click, send, visit, wait } = await chrome(t, (url, _, method, body) => {
    if (url.endsWith('/auth/me')) return { data: { user_id: id(6), tenant_id: workspace, role: 'super_admin',
      auth_method: 'cookie-session', scopes: ['system.admin', 'diag:run'] } };
    if (url.endsWith('/capabilities')) return { data: { capabilities: [] } };
    if (url.endsWith('/nodes')) return page([nodes[0]]);
    if (url.endsWith('/routes')) return page([path]);
    if (url.endsWith('/routes/' + path.id)) return { data: path };
    if (method === 'POST' && url.endsWith('/diag-segment')) return { data: {
      task_id: JSON.parse(body).task_id, seq: 1, stage_state: 'completed', completed: true, throughput_mbps: 0,
      segments: [{ hop_index: 0, from_node_id: id(1), to_label: 'Beta', latency_ms: 19, handshake_rtt_ms: 5, dns_ms:0.375,
        reachable: true, packet_loss_pct: 0, error_message: '' }],
    } };
    if (method === 'POST' && url.endsWith('/diag-reachability')) return { data: {
      probe_id: JSON.parse(body).probe_id, reachable: true, latency_ms: 27, dns_ms: 6,
      resolved_ip: '192.0.2.1', error_message: '',
    } };
    return page([]);
  });
  await visit('/diag?rule_id=' + path.id, '#diag-host');
  await wait('document.querySelector("#diag-host").value === "example.test"');
  const submit = '.net-diag-form button[type=submit]:enabled';
  await click(submit);
  await wait('document.querySelector(".net-diag ol")?.innerText.includes("Handshake RTT 5 ms")');
  await wait('document.querySelector(".net-diag ol").innerText.includes("19.0 ms")');
  await wait('document.querySelector(".net-diag ol").innerText.includes("DNS lookup 0.375 ms")');
  await click('.net-matrix summary');
  await wait('document.querySelector(".net-matrix table")?.innerText.includes("Handshake RTT 5 ms")');
  await click('.net-switch button:has(.lucide-radio)');
  await click('#diag-reach-host');
  await send('Input.insertText', { text: 'example.test' });
  await click(submit);
  await wait('document.querySelector(".net-diag").innerText.includes("DNS lookup 6 ms")');
  await wait('document.querySelector(".net-diag").innerText.includes("27.0 ms")');
});

for (const locale of ['zh','en']) {
  test('throughput verifies signed neighbours at submit and explains old agents in '+locale, async t => {
    const selected = locale === 'zh' ? path : { ...path, hops: [{ ...path.hops[0],
      scheme:'cdn_wss', endpoint:'edge.example.test:22000/live/node?zone=east' }] };
    let paths = [selected, alternate];
    const calls = [];
    const {click,run,visit,wait,send} = await chrome(t,(url,_,method,body) => {
      if (url.endsWith('/auth/me')) return {data:{user_id:id(6),tenant_id:workspace,role:'super_admin',
        auth_method:'cookie-session',scopes:['system.admin','diag:run','speedtest:run']}};
      if (url.endsWith('/capabilities')) return {data:{capabilities:['routes.create','speedtest.run']}};
      if (url.endsWith('/nodes')) return page(nodes);
      if (url.endsWith('/routes')) return page(paths);
      if (url.endsWith('/status')) return {data:nodes.map(n => ({
        node_id:n.id,route_id:url.split('/').at(-2),applied_version:1,state:'synced',
      }))};
      if (method === 'POST' && url.endsWith('/diag-throughput')) {
        const req = JSON.parse(body);
        calls.push({url,req});
        return receipt(req, 'diag_upgrade_required');
      }
      return page([]);
    },locale);
    await visit('/diag','.net-switch button:has(.lucide-gauge)');
    await click('.net-switch button:has(.lucide-gauge)');
    await wait('document.querySelector("#diag-endpoint")?.value===' + JSON.stringify(selected.hops[0].endpoint));
    assert.equal(await run("document.querySelector('#diag-node').value"), id(2));
    assert.equal(await run("document.querySelector('#diag-throughput-prober').value"), id(1));
    assert.equal(await run("document.querySelectorAll('#diag-node option:enabled').length"),1);
    const start = '.net-test button[type=submit]:enabled';
    const chooseLast = async () => {
      for (const [key,code] of [['End',35],['Enter',13]]) {
        for (const type of ['keyDown','keyUp']) await send('Input.dispatchKeyEvent',{type,key,code:key,windowsVirtualKeyCode:code});
      }
    };
    await click('#diag-path');
    await wait('document.querySelector("#diag-path:open")');
    await chooseLast();
    await wait('document.querySelector("#diag-endpoint")?.value==="other.example.test:22001"');
    paths = [selected];
    await click('#diag-refresh:enabled');
    await wait('document.querySelector("#diag-path")?.value==="" && document.querySelector("#diag-refresh:enabled")');
    assert.equal(await run("document.querySelectorAll('#diag-path option:enabled').length"), 1);
    assert.ok(await run("!!document.querySelector('.net-test [role=alert]')"));
    assert.ok(!await run("document.querySelector('#diag-endpoint') || document.querySelector('.net-test button[type=submit]:enabled')"));
    assert.equal(calls.length, 0);
    await click('#diag-path');
    await wait('document.querySelector("#diag-path:open")');
    await chooseLast();
    await wait('document.querySelector("#diag-endpoint")?.value===' + JSON.stringify(selected.hops[0].endpoint));
    assert.ok(!await run("!!document.querySelector('.net-test [role=alert]')"));
    await click(start);
    const help = locale === 'en' ? 'Upgrade both' : '升级';
    await wait("document.querySelector('.net-diag [role=alert]')?.innerText.includes("+JSON.stringify(help)+")");
    assert.equal(calls[0].url,'/api/v1/nodes/'+id(1)+'/diag-throughput');
    assert.equal(calls[0].req.endpoint,selected.hops[0].endpoint);
    assert.equal(calls[0].req.target_node_id,id(2));
    assert.equal(calls[0].req.streams,1);
    assert.equal(calls[0].req.scheme,selected.hops[0].scheme);
    assert.ok(!('scheme_kind' in calls[0].req));
    assert.ok(!('tunnel_credential' in calls[0].req));
    paths = [];
    await click(start);
    await wait("document.querySelector('#diag-no-path')");
    assert.equal(await run("document.querySelectorAll('#diag-node,#diag-endpoint').length"),0);
    assert.equal(calls.length,1);
  });
}

test('15 second test supports bounded TCP streams and live UDP measurements',async t=>{
  const requests=[];
  const {visit,click,wait,run,send}=await chrome(t,(url,_,method,body)=>{
    if(url.endsWith('/auth/me'))return {data:{user_id:id(6),tenant_id:workspace,role:'super_admin',
      auth_method:'cookie-session',scopes:['system.admin','diag:run','speedtest:run']}};
    if(url.endsWith('/capabilities'))return {data:{capabilities:['routes.create','speedtest.run']}};
    if(url.endsWith('/nodes'))return page(nodes);
    if(url.endsWith('/routes'))return page([path,alternate]);
    if(url.endsWith('/status'))return {data:nodes.map(n=>({node_id:n.id,route_id:path.id,applied_version:1,state:'synced'}))};
    if(method==='POST'&&url.endsWith('/diag-throughput')){
      const request=JSON.parse(body);
      requests.push(request);
      return {data:{task_id:request.task_id,seq:1,stage_state:'started',completed:false,throughput_mbps:0,segments:[]}};
    }
    return page([]);
  });
  await send('Page.enable');
  await send('Page.addScriptToEvaluateOnNewDocument',{source:
    'window.EventSource=class extends EventTarget {constructor(){super(); window.fixtureStream=this;} close(){} };'});
  await visit('/diag','.net-switch button:has(.lucide-gauge)');
  await click('.net-switch button:has(.lucide-gauge)');
  await wait('document.querySelector("#diag-endpoint")?.value==="edge.example.test:22000"');
  const set=(selector,value)=>run('((el,value)=>{const select=el.tagName==="SELECT"; Object.getOwnPropertyDescriptor(select ? HTMLSelectElement.prototype : HTMLInputElement.prototype,"value").set.call(el,value);el.dispatchEvent(new Event(select?"change":"input",{bubbles:true}));})(document.querySelector('+JSON.stringify(selector)+'),'+JSON.stringify(value)+')');
  const start='.net-test button[type=submit]';
  await set('#diag-bandwidth','8191');
  assert.ok(await run('document.querySelector(".net-test button[type=submit]").disabled'));
  await set('#diag-bandwidth','8000000');
  await set('#diag-max-bytes','268435457');
  assert.ok(await run('document.querySelector(".net-test button[type=submit]").disabled'));
  await set('#diag-max-bytes','65536000');
  await set('#diag-streams','8');
  const emit=(seq,throughput_mbps,completed=false,stats={})=>run('fixtureStream.dispatchEvent(new MessageEvent("diag.progress",{data:'+
    JSON.stringify(JSON.stringify({task_id:requests.at(-1).task_id,seq,stage_state:completed?3:2,completed,throughput_mbps,
      segments:[],bytes_transferred:seq*1000000,...stats}))+'}))');
  for(const protocol of ['tcp','udp']) {
    await set('#diag-protocol',protocol);
    await click(start+':enabled');
    await wait('document.querySelector("#diag-speed") && document.querySelector(".net-diag").innerText.includes("Started")');
    const req=requests.at(-1);
    assert.equal(req.protocol,protocol);
    assert.equal(req.duration_secs,15);
    assert.equal(req.streams,protocol==='tcp'?8:1);
    assert.equal(req.max_bytes,65536000);
    assert.equal(req.bandwidth_bps,8000000);
    await emit(2,6.5);
    await wait('document.querySelector("#diag-speed").innerText==="6.5"');
    await emit(3,7.2);
    await wait('document.querySelector("#diag-speed").innerText==="7.2"');
    await emit(2,1.1);
    assert.equal(await run('document.querySelector("#diag-speed").innerText'),'7.2');
    await emit(4,7.3,true,protocol==='udp'?{packets_sent:100,packets_received:98,packet_loss_pct:2,jitter_ms:1.75}:{});
    await wait('document.querySelector("#diag-speed").innerText==="7.3"');
    await wait('document.querySelector("[data-throughput-bytes]").innerText.includes("4,000,000")');
    if(protocol==='udp') await wait('document.querySelector("[data-throughput-packets]")?.innerText.includes("1.75")');
  }
});

test('a member checks a signed ingress and its neighbours without fetching the admin inventory',async t=>{
  const requests=[];
  let forged=false;
  const {run,visit,wait,click}=await chrome(t,(url,q,method,body)=>{
    requests.push(url);
    if(url.endsWith('/auth/me'))return {data:{user_id:id(6),tenant_id:workspace,role:'user',
      auth_method:'cookie-session',scopes:['diag:run']}};
    if(url.endsWith('/capabilities'))return {data:{capabilities:['speedtest.run']}};
    if(url.endsWith('/routes'))return page([path,alternate]);
    if(url.endsWith('/routes/'+path.id))return {data:path};
    if(method==='POST' && url.endsWith('/diag-listener')){
      const request=JSON.parse(body);
      assert.deepEqual(Object.keys(request).sort(),['rule_id','task_id']);
      assert.equal(request.rule_id,path.id);
      assert.equal(url,'/api/v1/nodes/'+id(1)+'/diag-listener');
      return {data:{node_id:id(1),rule_id:path.id,listening:true,reachable:forged,
        latency_ms:forged?25:0,checked_from_node_id:id(forged?3:2)}};
    }
    if(method==='POST' && url.endsWith('/diag-segment')) return {data:{
      task_id:JSON.parse(body).task_id,seq:1,completed:true,throughput_mbps:0,stage_state:'completed',
      segments:[{hop_index:0,from_node_id:id(1),to_label:id(2),latency_ms:1.2,packet_loss_pct:0,reachable:true,
        handshake_rtt_ms:1},{hop_index:1,from_node_id:id(2),to_label:'example.test',latency_ms:20,packet_loss_pct:0,reachable:true,dns_ms:0.7}]}};
    return page([]);
  });
  await visit('/diag?rule_id='+path.id,'#diag-host');
  await wait('document.querySelector("#diag-host").value==="example.test"');
  assert.equal(await run('document.querySelector("#diag-host").readOnly'), true);
  assert.equal(await run('document.querySelectorAll(".net-switch .lucide-gauge,.net-switch .lucide-radio").length'),0);
  const button='.net-diag-form button[type=submit]:enabled';
  await click(button);
  await wait('document.querySelector(".net-diag ol")?.innerText.includes("0.7 ms")');
  const body=await run('document.querySelector("[data-listener-status]").innerText');
  assert.match(body,/Local port is listening/);
  assert.match(body,/Unreachable from the adjacent node/);
  assert.equal(requests.some(url=>url.endsWith('/nodes')),false);
  const visible=await run('document.querySelector(".net-diag ol").outerHTML');
  assert.match(visible,/Segment 1/);
  assert.doesNotMatch(visible,/00000000|example.test/);
  assert.equal(await run('!!document.querySelector(".net-matrix")'),false);
  forged=true;
  await click(button);
  await wait('document.querySelector(".net-diag").innerText.includes("No verified ingress result")');
  assert.equal(await run('!!document.querySelector("[data-listener-status]")'),false);
  await wait('document.querySelector(".net-diag ol")?.innerText.includes("0.7 ms")');
  await run(`{ const field=document.querySelector('#diag-rule'); field.value='${alternate.id}'; field.dispatchEvent(new Event('change', { bubbles:true })); }`);
  await wait('!document.querySelector(".net-diag ol") && !document.querySelector("[data-listener-status]")');
});
