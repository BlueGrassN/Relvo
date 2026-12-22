// Production bundle, deterministic dashboard responses and the real browser.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { entry, relay, fixture } from './forwarding.fixture.mjs';

function server() {
  const { routes, api, requests } = fixture();
  const workspace = api('/api/v1/auth/me', new URLSearchParams()).data.tenant_id;
  const route = { id: 'c1111111-1111-4111-8111-111111111111', workspace_id: workspace,
    lifecycle_state: 'active', remark: 'Example', traffic_used_bytes: 0, protocol: 'tcp' };
  routes.push(route);
  const state = { member: false, empty: false, failed: false, requests, workspace, route };
  const serve = (path, query, method, body) => {
    const response = api(path, query, method, body);
    if (path.endsWith('/auth/me')) response.data.tenant_id = state.workspace;
    if (path.endsWith('/auth/me') && state.member) Object.assign(response.data, { role: 'user', scopes: [] });
    if (path.endsWith('/diag/links')) return { data: [] };
    if (!path.endsWith('/rollups') && !path.endsWith('/interfaces')) return response;
    const kind = query.get('bucket_type');
    const seconds = { minute: 60, hour: 3600, day: 86400 }[kind];
    const end = Date.parse(query.get('to'));
    const last = Math.floor(end / 1000 / seconds);
    const id = path.split('/').at(-2);
    const items = [];
    if (path.endsWith('/interfaces') && state.failed) return undefined;
    for (let i=1; i<=12; i++) {
      const age = kind === 'day' && path.endsWith('/interfaces') ? i - 1 : i;
      const bucket_start = new Date((last - age) * seconds * 1000).toISOString();
      const slot = { bucket_type: kind, bucket_start };
      if (path.endsWith('/interfaces')) {
        if (state.empty || i === 5) continue;
        items.push({ ...slot, node_id: id, rx_bytes: 1024 * (id === relay.id ? 200 : i * 3),
          tx_bytes: 1024 * (21 - i), observed_seconds: i === 2 || age === 0 ? 5 : seconds });
      } else if (id === route.id) {
        const multiplier = state.workspace === workspace ? 1 : 2;
        items.push({ ...slot, route_id: id, billed_bytes: 1024 * i * multiplier, wire_bytes: 1024 * (13 - i) * 2,
          raw_in_bytes: 10, raw_out_bytes: 20 });
      } else if (id === entry.id) {
        items.push({ ...slot, node_id: id, nic_rx_bytes: 4096 * i, nic_tx_bytes: 4096 * (12 - i),
          counted_quota_bytes: 4096 * (12 - i) });
      }
    }
    return { data: { items, total: items.length, page: 1, per_page: 200 } };
  };
  return { serve, state };
}

const plots = '[data-plot="system"] .recharts-area';
const details = '/dashboard?view=traffic';

test('traffic separates billable, forwarding and sampled bytes on every dashboard skin', { timeout: 90_000 }, async t => {
  const { serve, state } = server();
  const { run, visit, shot, width, wait, send, click } = await chrome(t, serve, 'zh');
  await send('Emulation.setEmulatedMedia', { features: [{ name:'prefers-reduced-motion', value:'reduce' }] });
  await width(1440, 1000);
  await visit(details, plots);
  await wait('document.querySelectorAll("[data-plot]").length === 3');
  assert.equal(await run('document.querySelector(".ov-scope bdi").innerText'), state.workspace);
  for (const [name, expected] of Object.entries({ billed:'78 KiB', wire:'156 KiB', forwardRx:'312 KiB',
    forwardTx:'264 KiB', nicCounted:'264 KiB', interfaceRx:'219 KiB', interfaceTx:'158 KiB' })) {
    assert.equal(await run('document.querySelector("[data-track=' + name + '] strong").innerText'), expected, name);
  }
  assert.match(await run('document.querySelector("[data-coverage=partial]").innerText'), /11\/30/);
  assert.match(await run('document.querySelector("[data-interface-month]").innerText'), /本月（UTC）/);
  await run('document.querySelector("[data-comparison=true]").scrollIntoView({ block: "start", behavior: "instant" })');
  await shot('comparison');
  await run('((select) => { select.value=' + JSON.stringify(relay.id) +
    ';select.dispatchEvent(new Event("change",{bubbles:true})) })(document.querySelector("[data-system-traffic] select"))');
  await wait('document.querySelector("[data-track=interfaceRx] strong")?.innerText==="2.15 MiB"');
  await click('[data-track=interfaceTx]');
  assert.equal(await run('document.querySelector("[data-track=interfaceTx]").ariaPressed'), 'false');
  await click('.ov-range button:first-child');
  await wait('document.querySelector("[data-coverage]")?.innerText.includes("11/1440")');
  assert.equal(await run('!!document.querySelector("[data-interface-month]")'), false);
  assert.ok(state.requests.some(([path,q])=>path.endsWith('/' + relay.id + '/interfaces') && q.includes('bucket_type=minute')));
  assert.ok(state.requests.some(([path,q])=>path.endsWith('/routes') && q.includes('workspace_id='+state.workspace)));
  for (const skin of ['studio', 'grid', 'orbit', 'coast', 'flux']) {
    await run('localStorage.setItem("relvo.skin",' + JSON.stringify(skin) + ')');
    await width(390, 844);
    await visit(details + '&skin=' + skin, plots);
    await wait('document.querySelectorAll("[data-plot] .recharts-wrapper").length===3');
    assert.equal(await run('document.documentElement.dataset.relvoSkin'), skin);
    assert.ok(await run('document.documentElement.scrollWidth <= innerWidth'), skin + ' page width');
    assert.ok(await run('Array.from(document.querySelectorAll(".ov-chart")).every(el=>el.scrollWidth <= el.clientWidth+1)'),
      skin + ' card width');
    if (skin === 'studio') {
      await run('document.querySelector("[data-system-traffic]").scrollIntoView({ block: "start", behavior: "instant" })');
      await shot('comparison-narrow');
    }
  }
});

test('missing interface samples, retry and member permissions are independent of billing', { timeout: 45_000 }, async t => {
  const { serve, state } = server();
  const { visit, run, click, wait } = await chrome(t, serve);
  state.failed = true;
  await visit(details, '[data-system-traffic] [role=alert]');
  await wait('document.querySelector("[data-plot=route]")');
  state.failed = false;
  state.empty = true;
  await click('[data-system-traffic] button');
  await wait('document.querySelector("[data-system-traffic]").innerText.includes("No interface samples")');
  assert.ok(await run('!document.querySelector("[data-plot=system]")'));
  state.member = true;
  state.requests.length = 0;
  await visit(details + '&member=1', '[data-plot=route]');
  assert.equal(await run('!!document.querySelector("[data-system-traffic], [data-plot=node]")'), false);
  assert.ok(!state.requests.some(([path]) => path.endsWith('/interfaces')));
});

test('a workspace reload uses the new rule and grant scope while host counters stay independent',
  { timeout: 45_000 }, async t => {
    const { serve, state } = server();
    const { visit, run, wait } = await chrome(t, serve);
    await visit(details, plots);
    await wait('document.querySelector("[data-track=billed] strong")?.innerText==="78 KiB"');
    const previous = state.route.id;
    state.workspace = 'd2222222-2222-4222-8222-222222222222';
    Object.assign(state.route, { id: 'e3333333-3333-4333-8333-333333333333', workspace_id: state.workspace });
    state.requests.length = 0;
    await visit(details + '&reload=1', plots);
    await wait('document.querySelector("[data-track=billed] strong")?.innerText==="156 KiB"');
    assert.equal(await run('document.querySelector(".ov-scope bdi").innerText'), state.workspace);
    assert.equal(await run('document.querySelector("[data-track=interfaceRx] strong").innerText'), '219 KiB');
    assert.ok(!state.requests.some(([path]) => path.includes(previous)));
    for (const name of ['/routes', '/quota-grants']) {
      const requests = state.requests.filter(([path]) => path.endsWith(name));
      assert.ok(requests.length > 0);
      assert.ok(requests.every(([, query]) => new URLSearchParams(query).get('workspace_id') === state.workspace));
    }
  });
