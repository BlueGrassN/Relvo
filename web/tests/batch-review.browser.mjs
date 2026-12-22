// npm run build && CHROME_PATH=... node --test tests/batch-review.browser.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chrome } from './panels-chrome.mjs';
import { alternate, entry, fixture, ingress } from './forwarding.fixture.mjs';

const get = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';
const primary = 'dialog:modal .rv-panel-foot .rv-primary';
const modal = 'dialog:modal';
const item = '[data-sort-row]';
const review = '[data-batch-preview]';
for (const [locale,screen] of [['zh', 360], ['en', 1280]]) {
  test('server filters, drag and reviewed changes in ' + locale, {timeout:45000}, async t => {
    const {api,routes} = fixture();
    const calls = [], previews = [], writes = [];
    for (let n=0;n<2;n++) api('/api/v1/routes', new URLSearchParams(), 'POST', JSON.stringify({
      workspace_id:'a330d100-1d70-418f-96a0-000000000001', protocol:'tcp', matcher_type:'port',
      targets:[{host:'origin.example',port:443}], remark:'Rule ' + (n+1), hops:[], direction:'forward',
      ingress_group_id:ingress.id, traffic_limit_bytes:100,
    }));
    const {visit,click,run,wait,send,width,esc} = await chrome(t, (path, query, method, text) => {
      if (path.endsWith('/routes') && method==='GET') calls.push(Object.fromEntries(query));
      if (path.endsWith('/batch-ops/preview')) {
        const body = JSON.parse(text);
        previews.push(body);
        return {data:{mode:body.mode, op:body.op, results:body.route_ids.map((route_id, index) =>
          index ? {index,route_id,ok:false,error:{code:'CONFLICT',message:'fixture-details',request_id:'r4',details:{}}}
            : {index,route_id,ok:true,change:{config_revision:'revision-1',before:['original.example:443'],after:['new.example:80'],affected_node_count:2}})}};
      }
      if (path.endsWith('/batch-ops')) {
        const body = JSON.parse(text);
        writes.push(body);
        return {data:{mode:body.mode, op:body.op,results:body.route_ids.map((route_id,index) => ({route_id,index,ok:true}))}};
      }
      return api(path,query,method,text);
    }, locale);
    const press = async selector => {
      await wait(get(selector+':enabled'));
      await wait('[...document.querySelectorAll("dialog:modal")].every(el => !el.getAnimations({subtree:true}).some(a => a.effect.getTiming().iterations!==Infinity))');
      await click(selector);
    };
    const set = async (selector,value) => {
      await wait(get(selector));
      await run('((el,value)=>{const select=el.tagName==="SELECT"; Object.getOwnPropertyDescriptor(select ? HTMLSelectElement.prototype : HTMLInputElement.prototype,"value").set.call(el,value);el.dispatchEvent(new Event(select?"change":"input",{bubbles:true}));})('+get(selector)+','+JSON.stringify(value)+')');
      await wait(get(selector)+'.value==='+JSON.stringify(value));
    };
    await width(screen, 910);
    await visit('/routes','.rt-name-button');
    await press('.rt-toolbar button[aria-controls]');
    await set('.rt-filter select:first-of-type','tcp');
    await wait(get('.rt-name-button'));
    await set('.rt-filter select:last-of-type','active');
    await wait(get('.rt-name-button'));
    await set('.rt-toolbar input[type=search]','origin.example:443');
    await wait('performance.getEntriesByType("resource").some(r=>r.name.includes("q=origin.example"))');
    await wait(get('.rt-name-button'));
    assert.equal(calls.at(-1).q,'origin.example:443');
    assert.equal(calls.at(-1).lifecycle_state,'active');
    assert.equal(calls.at(-1).protocol,'tcp');
    await press('.rt-toolbar button:first-of-type');
    await press('[data-batch-op=set_sort_order]');
    await wait(get(item));
    const key = async (key,code,k) => {
      for (const type of ['keyDown','keyUp']) await send('Input.dispatchKeyEvent',{type,key,code,windowsVirtualKeyCode:k});
    };
    const steady = () => wait('[...document.querySelectorAll("dialog:modal")].every(el => !el.getAnimations({subtree:true}).some(a => a.effect.getTiming().iterations!==Infinity))');
    await steady();
    await run(get(item + ' [data-sort-grip]')+'.focus()');
    await key(' ','Space',32);
    await wait(get(item + ' [data-sort-grip]')+'.getAttribute("aria-pressed")==="true"');
    await run('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))');
    await key('ArrowDown','ArrowDown',40);
    await wait(get(item)+'.style.transform.includes("translate")');
    await steady();
    await key(' ','Space',32);
    await wait(get(item)+'.dataset.sortRow==='+JSON.stringify(routes[1].id));
    await press(item + ' button:last-child');
    await wait(get(item)+'.dataset.sortRow==='+JSON.stringify(routes[0].id));
    await steady();
    const points=await run('Array.from(document.querySelectorAll("[data-sort-grip]"),e=>{const r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})');
    // dnd-kit temporarily consumes clicks at document capture after a pointer drag.
    // Watch it release its listener before clicking the real action buttons.
    const captureClicks = async () => {
      const reply = await send('Runtime.evaluate', {
        expression: '(getEventListeners(document).click ?? []).filter(entry => entry.useCapture).length',
        includeCommandLineAPI: true, returnByValue: true,
      });
      assert.equal(reply.exceptionDetails, undefined);
      return reply.result.value;
    };
    const beforeDrag = await captureClicks();
    const [a,b] = points, midway={x:a.x,y:a.y+8};
    if(screen<600) {
      await send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:1});
      for(const [type,p] of [['touchStart',a],['touchMove',midway],['touchMove',b],['touchEnd',null]]) {
        await send('Input.dispatchTouchEvent',{type,touchPoints:p?[p]:[]});
        await run('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))');
      }
      await send('Emulation.setTouchEmulationEnabled',{enabled:false});
    } else {
      for(const [type,p] of [['mousePressed',a],['mouseMoved',midway],['mouseMoved',b],['mouseReleased',b]]){
        await send('Input.dispatchMouseEvent',{type,...p,button:'left',buttons:type==='mouseReleased'?0:1,clickCount:1});
        await run('new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))');
      }
    }
    await wait(get(item)+'.dataset.sortRow==='+JSON.stringify(routes[1].id));
    await t.waitFor(async () => assert.equal(await captureClicks(), beforeDrag));
    await press(primary);
    await wait(get('dialog:modal [data-batch-selection]'));
    assert.equal(writes.length, 0);
    await press(primary);
    await wait('!'+get(modal));
    assert.equal(writes.length, 1);
    assert.deepEqual(writes[0].params.sort_orders, [routes[1],routes[0]].map(({id},sort_order)=>({route_id:id,sort_order})));
    await press('.rt-toolbar button:first-of-type');
    for (const op of ['switch_ingress','switch_egress','replace_target']) {
      await press('[data-batch-op='+op+']');
      if(op==='switch_ingress') {
        assert.deepEqual(await run('Array.from(document.querySelectorAll("#batch-group option"), option => option.value)'), ['', ingress.id]);
        await set('#batch-group', ingress.id);
        assert.deepEqual(await run('Array.from(document.querySelectorAll("#batch-pinned option"), option => option.value)'), ['', entry.id]);
        await set('#batch-pinned', entry.id);
        await set('#batch-group', '');
        assert.equal(await run(get('#batch-pinned')+'.value'), '');
        await set('#batch-group', ingress.id);
      }
      if(op==='switch_egress') {
        const group = ingress.id.slice(0, -1) + '2';
        await set('#batch-egress-group', group);
        assert.equal(await run('document.querySelectorAll("#batch-egress option").length'), 3);
        await set('#batch-egress', alternate.id);
        await set('#batch-egress-endpoint', ' edge.example:8443/ws?mode=1 ');
      }
      if(op==='replace_target') { await set('#batch-host','new.example'); await set('#batch-port','80'); }
      await press(primary);
      await wait(get(review));
      assert.equal(writes.length,1);
      assert.equal(previews.at(-1).op,op);
      if (op === 'switch_egress') {
        assert.equal(previews.at(-1).params.egress_group_id, ingress.id.slice(0, -1) + '2');
        assert.equal(previews.at(-1).params.egress_endpoint, 'edge.example:8443/ws?mode=1');
      }
      const copy = await run(get(review)+'.innerText');
      assert.match(copy,/original.example:443/);
      assert.match(copy,/new.example:80/);
      assert.doesNotMatch(copy,/fixture-details/);
      assert.ok(await run('document.documentElement.scrollWidth <= innerWidth'));
      if(op==='replace_target') await press(primary);
      else await esc();
      await wait('!'+get(modal));
    }
    assert.equal(writes.length,2);
    assert.deepEqual(writes[1].expected_revisions,{[routes[0].id]:'revision-1'});
    assert.deepEqual(writes[1].route_ids,[routes[0].id]);
    assert.equal(previews.length,3);
    assert.equal(await run('document.querySelectorAll(".rt-batch li").length'),2);
    await send('Page.stopLoading');
  });
}

test('dense rules and global rule search outside the visible page', {timeout:45000},async t=>{
  const {api,routes}=fixture();
  const workspace_id='a330d100-1d70-418f-96a0-000000000001';
  for(let n=0;n<26;n++)api('/api/v1/routes',new URLSearchParams(),'POST',JSON.stringify({
    workspace_id,protocol:'tcp',matcher_type:'port',targets:[{host:'example.org',port:443}],
    remark:'Entry '+(n+1),hops:[],direction:'forward',ingress_group_id:ingress.id,traffic_limit_bytes:1024,
  }));
  const {visit,wait,run,width,send} = await chrome(t,(path,query,method,text)=>{
    if(path.endsWith('/routes') && method==='GET'){
      const found=query.get('q')==='account-search';
      const items=found?[routes[25]]:routes.slice(0,25);
      return {data:{items,per_page:Number(query.get('per_page')??25),page:1,total:found?1:26}};
    }
    return api(path,query,method,text);
  });
  await width(1536,1080);
  await visit('/routes','.rt-name-button');
  const count=await run('Array.from(document.querySelectorAll(".rt-name-button")).filter(b=>b.getBoundingClientRect().bottom<=innerHeight).length');
  t.diagnostic(String(count)+' list rows visible at 1536×1080');
  assert.ok(count>=20);
  assert.equal(await run('document.body.innerText.includes("Entry 26")'),false);
  await send('Input.dispatchKeyEvent',{type:'keyDown',key:'k',code:'KeyK',modifiers:2});
  await send('Input.dispatchKeyEvent',{type:'keyUp',key:'k',code:'KeyK',modifiers:0});
  await wait('document.activeElement?.matches("[cmdk-input]")');
  await send('Input.insertText',{text:'account-search'});
  await wait('document.querySelector(".rv-palette")?.innerText.includes("Entry 26")');
  await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
  await wait('document.querySelector("dialog:modal:not(.rv-palette)")?.innerText.includes("Entry 26")');
});

test('managed paths cannot be resumed, edited, reused or included in a selection range', {timeout:30000}, async t => {
  const {api, routes} = fixture();
  for (const name of ['Direct A', 'Restricted', 'Direct B']) {
    api('/api/v1/routes', new URLSearchParams(), 'POST', JSON.stringify({
      workspace_id:'a330d100-1d70-418f-96a0-000000000001', protocol:'tcp', matcher_type:'port',
      targets:[{host:'origin.example',port:443}], remark:name, hops:[], direction:'forward',
      ingress_group_id:ingress.id, traffic_limit_bytes:100,
    }));
  }
  Object.assign(routes[1], { targets: [], hops: [], lifecycle_state: 'suspended', management: 'unavailable' });
  const writes = [];
  const { visit, run, wait, click } = await chrome(t, (path, query, method, body) => {
    if (method !== 'GET' && path.includes('/routes')) writes.push(path);
    if (path.endsWith('/status')) return {data:[]};
    return api(path, query, method, body);
  }, 'en');
  const row = '.rt-list tbody tr:nth-child(2)';
  const checks = '.rt-list tbody input[type=checkbox]';
  const values = 'Array.from(document.querySelectorAll("' + checks + '"),e=>e.checked)';
  await visit('/routes', row + ' .rt-name-button');
  assert.match(await run(get(row) + '.innerText'), /Managed path/);
  assert.doesNotMatch(await run(get(row) + '.innerText'), /\bDirect\b/);
  assert.ok(await run(get(row + ' input[type=checkbox]') + '.disabled'));
  assert.ok(!await run(get(row + ' [aria-label="Edit"],' + row + ' .rt-reuse') + '!=null'));
  await click('.rt-list tbody tr:first-child input[type=checkbox]');
  await run(get('.rt-list tbody tr:nth-child(3) input[type=checkbox]') +
    '.dispatchEvent(new MouseEvent("click",{bubbles:true,shiftKey:true}))');
  await wait(values + '.join()==="true,false,true"');
  await click('.rt-toolbar button:first-of-type');
  await wait(values + '.every(value=>!value)');
  await click('.rt-toolbar button:first-of-type');
  await wait(values + '.join()==="true,false,true"');
  await click(row + ' .rt-name-button');
  await wait(get(modal) + '?.innerText.includes("cannot display the forwarding path")');
  const actions = await run('Array.from(document.querySelectorAll("dialog:modal button"),b=>b.textContent.trim())');
  for (const action of ['Edit', 'Resume']) assert.ok(!actions.includes(action));
  for (const action of ['Delete', 'Extend', 'Adjust Traffic']) assert.ok(actions.includes(action));
  assert.deepEqual(writes, []);
});

test('a conflicting write refreshes management restrictions and clears a stale batch selection', {timeout:30000}, async t => {
  const {api, routes} = fixture();
  for (const remark of ['Current rule', 'Released rule']) {
    api('/api/v1/routes',new URLSearchParams(),'POST',JSON.stringify({
      workspace_id:'a330d100-1d70-418f-96a0-000000000001', protocol:'tcp', matcher_type:'port',
      targets:[{host:'origin.example',port:443}], remark, hops:[], direction:'forward',
      ingress_group_id:ingress.id, traffic_limit_bytes:100,
    }));
  }
  Object.assign(routes[1], { management:'released', lifecycle_state:'suspended', targets:[] });
  const writes = [];
  const { visit, click, run, wait, esc } = await chrome(t, (path, query, method, body, res) => {
    if (path.endsWith('/status')) return { data:[] };
    if (path.endsWith('/suspend') && method === 'POST') {
      writes.push(path);
      routes[0].management = 'managed';
      res.statusCode = 409;
      return { code:'CONFLICT', message:'private-conflict', request_id:'managed-409', details:{} };
    }
    return api(path,query,method,body);
  }, 'en');
  const controls = 'Array.from(document.querySelectorAll("dialog:modal section[aria-label=Actions] button"), b=>b.textContent.trim())';
  const check = '.rt-list tbody tr:first-child input[type=checkbox]';
  await visit('/routes','.rt-name-button');
  await click(check);
  await wait(get(check) + '.checked');
  await click('.rt-name-button');
  await wait(controls + '.includes("Suspend")');
  await run('Array.from(document.querySelectorAll("dialog:modal section[aria-label=Actions] button")).find(b=>b.textContent.trim()==="Suspend").click()');
  await wait(get(modal) + '?.innerText.includes("managed-409")');
  await wait(get(modal) + '?.innerText.includes("read-only here")');
  assert.ok(!await run(get(modal) + '.innerText.includes("private-conflict")'));
  assert.deepEqual(await run(controls), []);
  await esc();
  await wait('!' + get(modal));
  await wait(get(check) + '.disabled && !' + get(check) + '.checked');
  await click('.rt-list tbody tr:nth-child(2) .rt-name-button');
  await wait(get(modal) + '?.innerText.includes("has been released")');
  assert.deepEqual(await run(controls), ['Delete']);
  assert.deepEqual(writes, ['/api/v1/routes/'+routes[0].id+'/suspend']);
});

test('rule drawer follows the live rate stream and scopes log reads to one rule', {timeout:30000}, async t => {
  const {api,routes} = fixture();
  const workspace_id = 'a330d100-1d70-418f-96a0-000000000001';
  const node_id = 'a330d100-1d70-418f-96a0-000000000010';
  api('/api/v1/routes', new URLSearchParams(), 'POST', JSON.stringify({
    workspace_id, protocol:'tcp', matcher_type:'port', targets:[{host:'example.org',port:443}],
    remark:'Live service', hops:[], direction:'forward', ingress_group_id:ingress.id, traffic_limit_bytes:1024,
  }));
  const route_id = routes[0].id;
  const logs = [];
  let state='received';
  const {visit,wait,run,click,send} = await chrome(t,(path,query,method,text)=>{
    if (path.endsWith('/auth/me')) {
      const identity=api(path,query,method,text);
      identity.data.scopes.push('diag:run');
      return identity;
    }
    if (path.endsWith('/routes/'+route_id+'/status')) return {data:[{
      route_id, node_id, state, desired_version:42, reported_version:42, applied_version:state==='synced'?42:41,
      actual_listen_port:32001, updated_at:new Date().toISOString(),
    }]};
    if (path.endsWith('/ring-log')) {
      logs.push(Object.fromEntries(query));
      return {data:{node_id,entries:[{route_id,timestamp:new Date().toISOString(),level:'error',
        target:'relvo.rule',message:'refused'}]}};
    }
    return api(path,query,method,text);
  }, 'en');
  await send("Page.enable");
  await send('Page.addScriptToEvaluateOnNewDocument',{source:
    'window.EventSource=class extends EventTarget {constructor(){super(); window.fixtureStream=this;} close(){} };'});
  await visit('/routes','.rt-name-button');
  await click('.rt-name-button');
  await wait(get('[data-route-rates]'));
  assert.equal(await run('document.body.innerText.includes("32001")'), false);
  const emit = (kind,data) => run('fixtureStream.dispatchEvent(new MessageEvent('+JSON.stringify(kind)+
    ',{data:'+JSON.stringify(JSON.stringify(data))+'}))');
  state='synced';
  await emit('route.status',{route_id,node_id});
  await wait('document.body.innerText.includes("32001")');
  const rate = {route_id, workspace_id, node_id, version:42, raw_in_bps:25000000, raw_out_bps:74000000,
    active_tcp:2,active_udp:4,collected_at_unix:Math.floor(Date.now()/1000)};
  await emit('route.rate',rate);
  await wait(get('[data-route-rates]')+'.innerText.includes("25 Mbps")');
  const displayed = await run(get('[data-route-rates]')+'.innerText');
  assert.match(displayed, /↑ 25 Mbps · ↓ 74 Mbps/);
  assert.match(displayed, /2 TCP connections · 4 UDP sessions/);
  for(const patch of [{workspace_id:node_id},{route_id:workspace_id},{node_id:workspace_id},
    {version:1},{raw_out_bps:-1},{collected_at_unix:1}]) {
    await emit('route.rate',{...rate,raw_in_bps:99000000,...patch});
  }
  assert.equal(await run(get('[data-route-rates]')+'.innerText.includes("99 Mbps")'), false);
  assert.equal(logs.length,0);
  await click('[data-route-log] summary');
  await wait(get('[data-route-errors]')+'?.innerText.includes("Connection refused")');
  assert.equal(logs[0].route_id,route_id);
  assert.equal(logs[0].min_level,'error');
  assert.equal(logs[0].since_unix,undefined);
  await click('[data-route-log] summary');
  await wait('!'+get('[data-route-errors]'));
});

test('cross-page range, confirmation and receipt preserve the chosen labels and IDs', {timeout:45000}, async t => {
  const {api,routes} = fixture();
  const writes = [];
  for (let n = 1; n <= 26; n++) api('/api/v1/routes', new URLSearchParams(), 'POST', JSON.stringify({
    workspace_id:'a330d100-1d70-418f-96a0-000000000001', protocol:'tcp', matcher_type:'port',
    targets:[{host:'origin.example',port:443}], remark:'Entry ' + n, hops:[], direction:'forward',
    ingress_group_id:ingress.id, traffic_limit_bytes:100,
  }));
  const {visit,wait,click,run,width} = await chrome(t,(path,query,method,text) => {
    if (path.endsWith('/routes') && method === 'GET') {
      const page = Number(query.get('page'));
      return {data:{items:routes.slice((page-1)*25,page*25),per_page:25,page,total:routes.length}};
    }
    if (path.endsWith('/batch-ops')) {
      const body = JSON.parse(text);
      writes.push(body);
      return {data:{...body, results:body.route_ids.map((route_id,index) => ({route_id,index,ok:true}))}};
    }
    return api(path,query,method,text);
  });
  const row = index => '.rt-list tbody tr:nth-child(' + index + ') input[type=checkbox]';
  const labels = selector => run('Array.from(document.querySelectorAll(' + JSON.stringify(selector) + '), item=>item.textContent)');
  await width(1440, 960);
  await visit('/routes', row(1));
  await click(row(1));
  await wait(get(row(1))+'.checked');
  await run(get(row(3))+'.dispatchEvent(new MouseEvent("click",{bubbles:true,shiftKey:true}))');
  await wait('document.querySelectorAll(".rt-list tbody input:checked").length === 3');
  await click('.rt-list button.min-h-8:last-child');
  await wait(get('.rt-name-button')+'?.textContent.includes("Entry 26")');
  await click(row(1));
  await wait(get(row(1))+'.checked');
  await click('[data-batch-op=suspend]');
  await wait(get('[data-batch-selection]'));
  const expected = ['Entry 1','Entry 2','Entry 3','Entry 26'];
  assert.deepEqual(await labels('[data-batch-selection] li'),expected);
  assert.equal(writes.length, 0);
  await wait('!document.querySelector("dialog:modal").getAnimations().length');
  await click(primary);
  await wait('!'+get(modal));
  await wait('document.querySelectorAll(".rt-batch li").length===4');
  assert.deepEqual(writes.map(b => b.route_ids), [[0,1,2,25].map(i => routes[i].id)]);
  assert.deepEqual(await labels('.rt-batch li span:first-child'), expected);
  assert.equal(await run(get(row(1))+'.checked'),false);
});
