// npm run build && CHROME_PATH=/path/to/chrome node --test tests/flows.browser.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { chrome } from './panels-chrome.mjs';

const workspace = '11111111-1111-4111-8111-111111111111';
const groupId = '22222222-2222-4222-8222-222222222222';
const nodeId = '33333333-3333-4333-8333-333333333333';
const ruleId = '44444444-4444-4444-8444-444444444444';

test('a member can reuse an ingress when only grant 41 is active', async t => {
  const reads = [];
  const policy = { id: 'policy', name: 'Active policy', traffic_limit_bytes: 100,
    max_rules: 10, max_ports: 5, allow_udp: false, allow_direct: true, reset_cycle: 'none', cutoff_mode: 'graceful_drain',
    allowed_ingress_group_ids: [groupId], allowed_egress_group_ids: [] };
  const grants = Array.from({ length: 41 }, (_, i) => ({ id: 'grant-' + i, workspace_id: workspace,
    read_only: false, policy_id: policy.id, total_bytes: 100, used_bytes: 0, expires_at: i === 40 ? null : '2001-01-01T00:00:00Z' }));
  const route = { id: ruleId, workspace_id: workspace, ingress_group_id: groupId, lifecycle_state: 'active',
    remark: 'Reusable', protocol: 'tcp', matcher_type: 'port', listen_port_start: 20443, listen_port_end: 20443,
    targets: [{ host: 'example.test', port: 443 }], hops: [], tags: [], traffic_used_bytes: 0 };
  const { visit, run, wait } = await chrome(t, (path, query) => {
    const page = Number(query.get('page') || 1);
    const per_page = Number(query.get('per_page') || 20);
    const list = rows => ({ data: { items: rows.slice((page - 1) * per_page, page * per_page), page, per_page, total: rows.length } });
    if (path.endsWith('/auth/me')) return { data: { user_id: workspace, role: 'user',
      auth_method: 'cookie-session', tenant_id: workspace, scopes: [] } };
    if (path.endsWith('/capabilities')) return { data: { capabilities: ['routes.create'] } };
    if (path.endsWith('/quota-grants')) { reads.push(page); return list(grants); }
    if (path.endsWith('/quota-policies')) return list([policy]);
    if (path.endsWith('/routes')) return list([route]);
    if (path.endsWith('/announcements')) return list([]);
  });
  await visit('/portal', '.pt-rule');
  assert.equal(reads.some(page => page > 1), false);
  await run('location.search = "?create=1"');
  await wait(`document.querySelector('#wiz-ingress option[value="${ruleId}"]')`);
  assert.deepEqual([...new Set(reads)], [1, 2, 3]);
});

test('new operator can set up forwarding and check delivery without typing IDs', { timeout: 90_000 }, async (t) => {
  let node, group, route, tokenRequests = 0, membership = [], batch, role = 'super_admin';
  const memberInventoryRequests = [];
  let scopes = ['system.admin', 'diag:run'];
  const api = async (path, query, method, body) => {
    const page = (items) => ({ data: { items, page: 1, per_page: Number(query.get('per_page') ?? 20), total: items.length } });
    if (path.endsWith('/auth/me')) return { data: { user_id: workspace, role,
      auth_method: 'cookie-session', tenant_id: workspace, scopes: role === 'user' ? [] : scopes } };
    if (path.endsWith('/capabilities')) return { data: { capabilities: ['routes.create'] } };
    if (path.endsWith('/settings/agent')) return { data: { host: 'agent.example.com', port: 9443, configured: true, suggested_ip: null } };
    if (role === 'user' && /\/(nodes|node-groups)(?:\/|$)/.test(path)) memberInventoryRequests.push(path);
    if (path.endsWith('/nodes')) {
      if (method === 'GET') return page(node ? [node] : []);
      node = { ...JSON.parse(body), id: nodeId, status: 'offline', origin: 'local', config_version: 1 };
      return { data: node };
    }
    if (path.endsWith('/nodes/' + nodeId)) return { data: node };
    if (path.endsWith('/enroll-token')) {
      tokenRequests++;
      return { data: { token: 'fixture-only', install_command: 'fixture-install', expires_at: new Date(Date.now() + 900000).toISOString() } };
    }
    if (path.endsWith('/node-groups')) {
      if (method === 'GET') return page(group ? [group] : []);
      group = { ...JSON.parse(body), id: groupId };
      return { data: group };
    }
    if (path.endsWith('/members')) {
      if (method === 'PUT') membership = JSON.parse(body).members;
      return { data: membership };
    }
    if (path.endsWith('/routes')) {
      if (method === 'GET') {
        if (!route) return page([]);
        const sameIngress = { ...route, id: '55555555-5555-4555-8555-555555555555', remark: '备用站点',
          listen_port_start: 20002, listen_port_end: 20002, matcher_value: '20002' };
        return page(role === 'user' ? [sameIngress, route] : [route]);
      }
      route = { ...JSON.parse(body), id: ruleId, lifecycle_state: 'active',
        listen_port_start: 20001, listen_port_end: 20001, matcher_value: '20001', traffic_used_bytes: 0 };
      return { data: route };
    }
    if (path.endsWith('/routes/' + ruleId)) return { data: route };
    if (path.endsWith('/routes/batch')) {
      batch = JSON.parse(body);
      return { data: { mode: batch.mode, results: batch.items.map((_, index) => ({ index, ok: true })) } };
    }
    if (path.endsWith('/status')) return { data: [{ node_id: nodeId, route_id: ruleId, state: 'synced',
      applied_version: 1, updated_at: new Date().toISOString() }] };
    if (/\/(announcements|quota-grants|quota-policies|rollups)$/.test(path)) return page([]);
  };
  const { click: dispatch, run, visit, wait, width, shot, esc } = await chrome(t, api, 'zh');
  const click = async (selector) => {
    // A query can replace a loading row and move the next action between frames.
    const button = 'document.querySelector(' + JSON.stringify(selector) + ')';
    await wait(button + ' && !' + button + '.disabled');
    await wait('!' + button + '.closest("dialog:modal")?.getAnimations().length');
    await run(button + '.scrollIntoView({block:"center", behavior:"instant"})');
    await wait(`(() => {
      const element = ${button};
      if (!element || element.closest('[inert]')) return false;
      const rect = element.getBoundingClientRect();
      return element.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
    })()`);
    await dispatch(selector);
  };
  const fill = async (selector, value) => run(`{
    const input = document.querySelector(${JSON.stringify(selector)});
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value").set.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event(input.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
  }`);
  const snap = async (name) => {
    await delay(120);
    await wait(`[...document.querySelectorAll("dialog:modal")].every(e =>
      e.getAnimations({ subtree: true }).every(a => a.effect.getTiming().iterations === Infinity))`);
    assert.ok(await run(`[...document.querySelectorAll("dialog:modal")].every(e => {
      const r = e.getBoundingClientRect();
      return r.left > 0 && r.top > 0 && Math.abs(r.left + r.right - innerWidth) < 2
        && Math.abs(r.top + r.bottom - innerHeight) < 2;
    })`), name);
    assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'), true, name);
    assert.equal(await run('[...document.querySelectorAll("dialog:modal .rv-panel-body")].every(e => e.scrollWidth <= e.clientWidth)'), true, name);
    await shot('relvo-operator-' + name);
  };
  const present = (selector) => wait('document.querySelector(' + JSON.stringify(selector) + ')');
  const primary = 'dialog:modal > .rv-panel-foot .rv-primary';
  const close = () => wait('!document.querySelector("dialog:modal")');
  const create = '.net-tools .rv-primary';
  await width(1400, 960);
  await visit('/nodes', create);
  await click(create);
  await present('#node-name');
  assert.equal(await run('document.querySelector("#node-tunnel-addr").checkVisibility()'), true);
  await click('#node-editor > .net-section > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await click('label:has(input[name="connectionMode"][value="direct"])');
  await wait('!document.querySelector("#node-tunnel-addr")');
  await click('#node-editor details details:has(#node-listen) > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await fill('#node-name', '上海入口 01');
  await fill('#node-listen', '10.0.0.8');
  await fill('#node-public', 'edge.example.com');
  await snap('node');
  await width(360, 800);
  await snap('node-mobile');
  await width(1400, 960);
  await click('#node-editor details details:has(#node-nat) > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await fill('#node-nat', '{');
  await click(primary);
  await wait('document.activeElement.id === "node-nat"');
  assert.equal(node, undefined);
  await fill('#node-nat', '');
  await click(primary);
  await present('dialog:modal code');
  await present('dialog:modal [data-status=offline]');
  assert.equal(node.tunnel_endpoint, null);
  await snap('install');
  assert.equal(tokenRequests, 1);
  assert.equal(await run('document.querySelector("dialog:modal .lucide-folder-tree")'), null);
  node.status = 'online';
  await click('dialog:modal button:has(.lucide-refresh-cw)');
  await present('dialog:modal [data-status=online]');
  await click('dialog:modal button:has(.lucide-folder-tree)');
  await wait('location.search.includes("groups") && document.querySelector(".net-step")');
  await wait('document.querySelector(".net-empty")');
  await wait('!document.body.innerText.includes("fixture-only")');
  await click(create);
  await present('#group-name');
  await fill('#group-name', '上海入口组');
  await click('#group-editor > button');
  await click(primary);
  await present('dialog .net-member');
  await wait('document.querySelector("dialog .net-step")?.innerText.includes("上海入口 01")');
  assert.ok(await run('document.querySelector(".net-step")?.innerText.includes("已创建")'));
  assert.equal(membership.length, 0);
  await snap('members');
  await click(primary);
  await present('.net-step a');
  assert.equal(membership[0].node_id, nodeId);
  assert.equal(group.public_addrs[0], 'edge.example.com');
  await click('.net-step a');
  await present('#wiz-ingress');
  assert.equal(await run('document.querySelector("#wiz-ingress").value'), groupId);
  assert.equal(await run('document.querySelector("#wiz-workspace").checkVisibility()'), false);
  await fill('#wiz-remark', '网站 HTTPS');
  await snap('ingress');
  await present('#target-0-host');
  await fill('#target-0-host', 'app.example.com');
  await fill('#target-0-port', '443');
  await snap('destination');
  await width(360, 800);
  await snap('mobile');
  await click(primary);
  await close();
  assert.equal(route.ingress_group_id, groupId);
  assert.equal(route.workspace_id, workspace);
  assert.equal(route.targets[0].host, 'app.example.com');
  assert.equal(route.targets[0].port, 443);
  await width(1400, 960);
  await click('.rv-card:has(> p[role=status]) > button');
  await present('dialog a[href*="/diag"]');
  await wait('document.querySelector("dialog:modal").innerText.includes("已同步")');
  await wait('document.querySelector("dialog:modal").innerText.includes("edge.example.com:20001")');
  await snap('status');
  await click('dialog a[href*="/diag"]');
  await wait('document.querySelector("#diag-host")?.value === "app.example.com"');
  assert.equal(await run('document.querySelector("#diag-rule").value'), ruleId);
  await snap('diagnostic');
  scopes = ['system.admin'];
  await visit('/routes', '.rt-name-button');
  await click('.rt-name-button');
  await wait('document.querySelector("dialog:modal")?.innerText.includes("已同步")');
  assert.equal(await run(`document.querySelector("dialog a[href*='/diag']")`), null);
  await esc();
  await close();
  await click('.rt-actions button:has(.lucide-layers)');
  await present('#batch-ingress');
  await wait('document.querySelector("#batch-ingress").options.length > 1');
  await fill('#batch-ingress', groupId);
  for (const i of [0, 1]) {
    await fill('#batch-' + i + '-host', 'app.example.com');
    await fill('#batch-' + i + '-port', '443');
  }
  await click(primary);
  await present('dialog section[role=status]');
  assert.deepEqual(batch.items.map(r => r.ingress_group_id), [groupId, groupId]);
  await esc();
  await close();
  await visit('/import', '#imp-pinned');
  await wait('document.querySelector("#imp-pinned").options.length > 1');
  await fill('#imp-pinned', nodeId);
  assert.equal(await run('document.querySelector("#imp-pinned").selectedOptions[0].text'), node.name);
  await snap('import');
  await visit('/backup', '#bk-export-password');
  await snap('backup');
  await visit('/portal', '.pt-rule');
  await click('.rt-plus');
  await present('#wiz-ingress');
  assert.equal(await run('!!document.querySelector("#wiz-workspace")'), false);
  await click(primary);
  await wait('document.activeElement.id === "wiz-ingress"');
  await fill('#wiz-ingress', groupId);
  await present('#target-0-host');
  assert.equal(await run('!!document.querySelector("#wiz-link, #wiz-multiplier")'), false);
  await esc();
  await close();

  role = 'user';
  await visit('/portal', '.pt-rule');
  await snap('portal');
  assert.equal(await run('document.querySelector(".pt-address code").textContent'), '20002');
  await width(320, 800);
  await snap('portal-mobile');
  await click('.pt-bulk summary');
  await present('.pt-bulk[open] button');
  assert.equal(await run('document.querySelector(".pt-bulk button").innerText'), '复制全部端口');
  assert.equal(await run(`(() => {
    const menu = document.querySelector('.pt-bulk .rt-actions').getBoundingClientRect();
    return menu.left >= 0 && menu.right <= innerWidth;
  })()`), true);
  await esc();
  await wait('!document.querySelector(".pt-bulk[open]")');
  assert.equal(await run(`(() => {
    const search = document.querySelector('.pt-search button[type=submit]');
    const label = document.createRange();
    label.selectNodeContents(search);
    return label.getClientRects().length === 1 && search.scrollWidth <= search.clientWidth
      && document.querySelector('.pt-search input').clientWidth >= 140;
  })()`), true);
  await width(1400, 960);
  await click('.rt-plus');
  await present('#wiz-ingress');
  assert.equal(await run('!!document.querySelector("#wiz-pinned, #wiz-workspace")'), false);
  assert.equal(await run('document.querySelector("#wiz-ingress").value'), '');
  await fill('#wiz-ingress', ruleId);
  assert.equal(await run('document.querySelector("#wiz-ingress").value'), ruleId);
  await present('#target-0-host');
  assert.equal(await run('!!document.querySelector(".rt-billing, #wiz-link, #wiz-multiplier")'), false);
  await fill('#target-0-host', 'member.example.com');
  await fill('#target-0-port', '443');
  await click(primary);
  await close();
  assert.equal(route.workspace_id, workspace);
  assert.equal(route.ingress_group_id, groupId);
  assert.equal(route.targets[0].host, 'member.example.com');
  route = undefined;
  await visit('/portal', '.pt-rules .rv-empty');
  assert.equal(await run('document.querySelector(".pt-empty").innerText.includes("管理员")'), true);
  assert.equal(await run('!!document.querySelector(".rt-plus, dialog:modal")'), false);
  assert.equal(await run('document.querySelector(".pt-toolbar").offsetHeight'), 0);
  assert.deepEqual(memberInventoryRequests, []);
});

test('workspace-wide copy and CSV stay separate from page and search actions', { timeout: 45000 }, async t => {
  const {visit, click, run, wait, width, send} = await chrome(t, (path, query) => {
    if (path.endsWith('/auth/me')) return {data:{user_id:workspace,tenant_id:workspace,role:'user',auth_method:'cookie-session',scopes:[]}};
    if (path.endsWith('/capabilities')) return {data:{capabilities:[]}};
    const page = (items,total=items.length) => ({data:{items,total,page:1,per_page:Number(query.get('per_page')||20)}});
    if (path.endsWith('/routes')) return page([{
      id:ruleId,workspace_id:workspace,ingress_group_id:groupId,ingress_public_addrs:['edge.example.com'],
      protocol:'tcp',matcher_type:'port',lifecycle_state:'active',listen_port_start:20001,listen_port_end:20001,
      remark:'Edge rule',targets:[{host:'example.test',port:443}],hops:[],tags:[],traffic_used_bytes:0,
    }],query.has('q') ? 1 : 201);
    if (/\/(announcements|quota-grants|quota-policies)$/.test(path)) return page([]);
  }, 'zh');
  await width(320, 810);
  await send("Page.enable");
  await send('Page.addScriptToEvaluateOnNewDocument',{source:`(() => {
    const original = window.fetch;
    window.ports = {reads:[],clipboard:[],downloads:[]};
    window.fetch = async (...args) => {
      const request = new Request(...args);
      const url = new URL(request.url);
      if (!url.pathname.endsWith('/routes/export-port-table')) return original(...args);
      ports.reads.push(Object.fromEntries(url.searchParams));
      if (url.searchParams.get('fmt') === 'csv') {
        return new Response('host,port_start\\nedge.example.com,20001\\nedge.example.com,20201\\n',
          {headers:{'content-type':'text/csv; charset=utf-8'}});
      }
      return Response.json({data:{total:201,rows:Array.from({length:201},(_,i)=>({
        host:'edge.example.com',port_start:20001+i,port_end:20001+i,
      }))}});
    };
    Object.defineProperty(navigator, 'clipboard', {value:{writeText: async value=>ports.clipboard.push(value)}});
    URL.createObjectURL = blob=>{blob.text().then(value=>ports.downloads.push(value));return 'blob:test'};
    HTMLAnchorElement.prototype.click = () => {};
  })()`});
  await visit('/portal','.pt-rule');
  await click('.pt-bulk summary');
  await wait('document.querySelector(".pt-bulk[open] [data-all-ports=copy]")');
  assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'),true);
  await click('[data-all-ports=copy]');
  await wait('ports.clipboard.length===1');
  const lines = (await run('ports.clipboard[0]')).split('\n');
  assert.equal(lines.length,201);
  assert.equal(lines[0],'edge.example.com:20001');
  assert.equal(lines.at(-1),'edge.example.com:20201');
  await click('.pt-bulk summary');
  await click('[data-all-ports=csv]');
  await wait('ports.downloads.length===1');
  assert.match(await run('ports.downloads[0]'),/edge.example.com,20201/);
  assert.deepEqual(await run('ports.reads'),['json','csv'].map(fmt=>({fmt,workspace_id:workspace})));
  await run(`(() => {
    const input = document.querySelector('.pt-search input');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input,'Edge');
    input.dispatchEvent(new Event('input',{bubbles:true}));
  })()`);
  await click('.pt-search button[type=submit]');
  await wait('document.querySelector(".pt-rules bdi") && document.querySelector(".pt-rule")');
  assert.equal(await run('document.querySelectorAll("[data-all-ports]").length'),0);
});
