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
      segments: [{ hop_index: 0, from_node_id: id(1), to_label: 'Beta', latency_ms: 19, handshake_rtt_ms: 5,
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
    let paths = [path, alternate];
    const calls = [];
    const {click,run,visit,wait} = await chrome(t,(url,_,method,body) => {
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
    await wait('document.querySelector("#diag-endpoint")?.value==="edge.example.test:22000"');
    assert.equal(await run("document.querySelector('#diag-node').value"), id(2));
    assert.equal(await run("document.querySelector('#diag-throughput-prober').value"), id(1));
    assert.equal(await run("document.querySelectorAll('#diag-node option:enabled').length"),1);
    const start = '.net-test button[type=submit]:enabled';
    await click('#diag-path');
    await wait('document.querySelector("#diag-path:open")');
    await click('#diag-path option:last-child');
    await wait('document.querySelector("#diag-endpoint")?.value==="other.example.test:22001"');
    paths = [path];
    await click('#diag-refresh:enabled');
    await wait('document.querySelector("#diag-path")?.value==="" && document.querySelector("#diag-refresh:enabled")');
    assert.equal(await run("document.querySelectorAll('#diag-path option:enabled').length"), 1);
    assert.ok(await run("!!document.querySelector('.net-test [role=alert]')"));
    assert.ok(!await run("document.querySelector('#diag-endpoint') || document.querySelector('.net-test button[type=submit]:enabled')"));
    assert.equal(calls.length, 0);
    await click('#diag-path');
    await wait('document.querySelector("#diag-path:open")');
    await click('#diag-path option:enabled');
    await wait('document.querySelector("#diag-endpoint")?.value==="edge.example.test:22000"');
    assert.ok(!await run("!!document.querySelector('.net-test [role=alert]')"));
    await click(start);
    const help = locale === 'en' ? 'Upgrade both' : '升级';
    await wait("document.querySelector('.net-diag [role=alert]')?.innerText.includes("+JSON.stringify(help)+")");
    assert.equal(calls[0].url,'/api/v1/nodes/'+id(1)+'/diag-throughput');
    assert.equal(calls[0].req.endpoint,path.hops[0].endpoint);
    assert.equal(calls[0].req.target_node_id,id(2));
    assert.equal(calls[0].req.streams,1);
    assert.equal(calls[0].req.scheme,'tls');
    assert.ok(!('scheme_kind' in calls[0].req));
    assert.ok(!('tunnel_credential' in calls[0].req));
    paths = [];
    await click(start);
    await wait("document.querySelector('#diag-no-path')");
    assert.equal(await run("document.querySelectorAll('#diag-node,#diag-endpoint').length"),0);
    assert.equal(calls.length,1);
  });
}
