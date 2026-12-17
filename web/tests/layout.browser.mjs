// Run after the production build with CHROME_PATH set to a local Chromium binary.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accounts } from './accounts.fixture.mjs';

const nodes = ['Tokyo', 'Frankfurt', 'Seattle', 'Paris'].map((name, index) => ({
  id: '931a7c16-0b07-48ba-9166-2393a8421b2' + index, name, origin: 'local', status: 'online',
  billing_reset_day: 1, billing_timezone: 'UTC', config_version: 1, node_billing_direction: 'nic_tx_only',
  over_limit_action: 'alert', tunnel_endpoint: { addr: name.toLowerCase() + '.example', port: 443 },
}));
const empty = { '/nodes': nodes };
const fits = 'document.documentElement.scrollWidth <= innerWidth';

test('Coast online fleet, empty traffic, sidebar and responsive navigation', { timeout: 90000 }, async t => {
  const { load, wait, evaluate, resize, screenshot, click, press, send } = await accounts(t);
  await send('Page.addScriptToEvaluateOnNewDocument', { source: "localStorage.setItem('relvo.skin', 'coast')" });
  await resize(1440, 1000);
  await load('/dashboard', { overview: empty });
  await wait('document.querySelectorAll(".c-record em:not([data-offline])").length === 4');
  await wait('document.querySelector(".c-chart .c-notice")');
  assert.ok(await evaluate('!document.querySelector(".c-plot")'));
  assert.deepEqual(await evaluate('Array.from(document.querySelectorAll(".c-chart button"), b => b.innerText)'),
    ['1 小时', '24 小时', '7 天']);
  await screenshot('dashboard');
  await click('.c-links a[href$="?view=traffic"]');
  await wait('document.querySelector(".ov-chart-empty") && location.search === "?view=traffic"');
  await wait('document.querySelectorAll(".ov-station[data-online=true]").length === 4');
  assert.equal(await evaluate('!!document.querySelector(".ov-plot")'), false);
  for (const width of [390, 360, 320]) {
    await resize(width, 844);
    await wait(fits);
    assert.equal(await evaluate('document.querySelector(".ov-range button").textContent'), '24 小时');
    assert.equal(await evaluate(`[...document.querySelectorAll('.ov-range button')].every(button => {
      const text = document.createRange();
      text.selectNodeContents(button);
      return text.getClientRects().length === 1 && button.scrollWidth <= button.clientWidth;
    })`), true, 'Chinese chart ranges at ' + width);
  }
  await resize(1440, 1000);
  await click('.c-links a[href$="/dashboard"]');
  await wait('document.querySelector(".c-home")');
  await click('.rv-collapse');
  await wait('document.querySelector(".rv-collapse[aria-expanded=false]")');
  await evaluate('document.querySelector(".rv-sidebar nav a").focus()');
  await wait('document.querySelector(".rv-nav-tip")');
  await press('Escape');
  await wait('!document.querySelector(".rv-nav-tip")');
  await click('.rv-bar .rv-tools button:last-child');
  await wait('document.documentElement.dataset.relvoTheme === "dark"');
  await screenshot('night');
  await click('.rv-search');
  await wait('document.querySelector(".rv-palette input:focus")');
  await screenshot('palette');
  await click('.rv-palette [data-value="action:theme"]');
  await wait('document.documentElement.dataset.relvoTheme === "light"');
  await load('/dashboard', { locale: 'en', overview: empty });
  await wait('document.querySelector(".rv-collapse[aria-expanded=false]")');
  await click('.rv-collapse');
  await screenshot('overview');
  for (const width of [981, 980, 768, 390, 320]) {
    await resize(width, 844);
    await wait(fits);
    if (width === 390) await screenshot('dashboard-mobile');
  }
  await resize(390, 844);
  await click('.rv-menu');
  await wait('document.querySelector(".rv-menu-sheet nav a[aria-current]")');
  await screenshot('navigation');
  await press('Escape');
  await wait('!document.querySelector(".rv-menu-sheet")');
  await click('.c-actions .c-add');
  await wait('location.pathname === "/test/nodes" && location.search === "?create=1"');
});

test('Studio setup opens node groups or starts a rule with the usable entry selected', { timeout: 90_000 }, async t => {
  const { load, wait, evaluate, resize, click } = await accounts(t);
  await resize(390, 844);
  await load('/dashboard', { overview: empty });
  await wait('document.querySelector(".st-trend .ov-welcome a")');
  assert.equal(await evaluate('document.querySelector(".st-summary .st-health .st-number").textContent'), '4 / 4');
  assert.equal(await evaluate('document.querySelector(".ov-welcome a").search'), '?tab=groups');
  await click('.st-summary .st-hero');
  await wait('location.search === "?view=traffic"');
  await wait('document.querySelectorAll(".ov-station[data-online=true]").length === 4');
  await click('.st-rail a.st-item[href$="/dashboard"]');
  await wait('document.querySelector(".st-trend .ov-welcome a")');
  await click('.ov-welcome a');
  await wait('location.pathname === "/test/nodes" && location.search === "?tab=groups"');
  const group = { id: '931a7c16-0b07-48ba-9166-2393a8421b2a', name: 'Ingress A', role: 'hybrid',
    multiplier_bps: 10000, overhead_factor_bps: 10000, billing_direction: 'both_sum', multiplier_mode: 'ingress_only' };
  const groups = { '/nodes': nodes, '/node-groups': [group],
    ['/node-groups/' + group.id + '/members']: [{ group_id: group.id, node_id: nodes[0].id }] };
  await load('/dashboard', { overview: groups, scopes: ['system.admin'] });
  await wait('document.querySelector(".ov-welcome a")?.pathname === "/test/routes"');
  assert.equal(await evaluate('document.querySelector(".st-summary .st-health .st-number").textContent'), '4 / 4');
  assert.equal(await evaluate(`!!document.querySelector('a[href$="/diag"]')`), false);
  await click('.ov-welcome a');
  await wait('document.querySelector("#wiz-ingress")?.value === "' + group.id + '"');
  await wait('document.querySelector("#wiz-entry")?.value === "' + nodes[0].id + '"');
  assert.equal(await evaluate('document.querySelector("#wiz-ingress").checkVisibility()'), false);
});

test('account surfaces across sizes', { timeout: 90000 }, async t => {
  const { load, wait, resize, screenshot, click, evaluate, type } = await accounts(t);
  await resize(1360, 900);
  for (const path of ['users', 'settings', 'account/security']) {
    await load('/' + path);
    await wait(fits);
    await screenshot(path.replace('/', '-'));
    await resize(360, 812);
    await wait(fits);
    await screenshot(path.replace('/', '-') + '-mobile');
    if (path === 'settings') {
      await click('.account-channel input[role=switch]');
      await wait('document.querySelector("#acct-tg-chat").required');
      await click('.account-save button');
      assert.equal(await evaluate('document.activeElement.id'), 'acct-tg-chat');
      assert.equal(await evaluate('calls.some(c => c.method === "PUT")'), false);
      await click('.account-save button[type=button]');
      await wait('!document.querySelector("#acct-tg-chat, .account-save")');
      await click('.account-channel input[role=switch]');
      await type('#acct-tg-chat', 'unfinished');
      await click('.account-channel input[role=switch]');
      await wait('!document.querySelector("#acct-tg-chat, .account-save")');
      await type('#acct-invite-ttl', '0');
      await click('.account-save button[type=submit]');
      await wait('document.querySelector(".account-save [role=status]")');
      assert.deepEqual(await evaluate('calls.filter(c => c.method === "PUT").map(c => c.fields)'), [['invite_ttl_hours']]);
    }
    await resize(1360, 900);
  }
});

test('Coast measured traffic, range selection, legend, connectivity and reduced motion', { timeout: 90000 }, async t => {
  const { load, evaluate, send, resize, wait, click, screenshot } = await accounts(t);
  await send('Page.addScriptToEvaluateOnNewDocument', { source: "localStorage.setItem('relvo.skin', 'coast')" });
  const id = '931a7c16-0b07-48ba-9166-2393a8421b2d';
  const today = new Date();
  today.setUTCHours(0, 0, 0, 0);
  const rows = Array.from({ length: 30 }, (_, i) => ({
    route_id: id, bucket_type: 'day', bucket_start: new Date(today.getTime() - (29 - i) * 86_400_000).toISOString(),
    billed_bytes: Math.round((3 + Math.sin(i) + (i % 5)) * 1024 ** 3),
    wire_bytes: Math.round((4 + Math.sin(i) + (i % 3)) * 1024 ** 3),
  }));
  const overview = {
    '/nodes': nodes.map((node, i) => i ? node : { ...node, status: 'offline' }),
    '/routes': [{ id, lifecycle_state: 'active', remark: 'A', traffic_used_bytes: 0 }],
    ['/traffic/routes/' + id + '/rollups']: rows,
  };
  await resize(1440, 1000);
  await load('/dashboard', { locale: 'en', overview });
  await wait('document.querySelector(".c-record em[data-offline]")');
  assert.equal(await evaluate('document.querySelectorAll(".c-record em[data-offline]").length'), 1);
  await click('.c-stats button:last-child');
  await wait('location.search === "?view=traffic"');
  await wait('document.querySelector(".ov-plot .recharts-area")');
  assert.equal(await evaluate('document.querySelectorAll(".ov-station[data-online=false]").length'), 1);
  assert.equal(await evaluate('document.querySelector(".ov-count").textContent'), '3 / 4');
  await screenshot('traffic');
  await click('.ov-tracks button:first-child');
  await wait('document.querySelector(".ov-tracks button[aria-pressed=false]")');
  await click('.ov-range button:first-child');
  await wait('document.querySelector(".ov-range button:first-child[aria-pressed=true]")');
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  await click('.rv-collapse');
  await wait('document.getAnimations().length === 0');
  await resize(360, 812);
  await wait(fits);
  await screenshot('traffic-mobile');
});

// The same endpoint serves all three resolutions. Respond to the actual
// requested interval, with different byte totals for each direction.
function rollups(routeId, dense = false) {
  const native = window.fetch;
  window.fetch = (...args) => {
    const { pathname, searchParams } = new URL(new Request(...args).url);
    if (!pathname.endsWith('/traffic/routes/' + routeId + '/rollups')) return native(...args);
    const bucket = searchParams.get('bucket_type');
    const end = Date.parse(searchParams.get('to'));
    const [count, step, bytes] = {
      minute: dense ? [120, 60_000, 7_500_000] : [48, 1_800_000, 7_500_000], hour: [7, 86_400_000, 1_000_000_000], day: [30, 86_400_000, 1_000_000_000],
    }[bucket];
    const unit = { minute: 60_000, hour: 3_600_000, day: 86_400_000 }[bucket];
    const last = Math.floor(end / unit) * unit;
    const items = Array.from({ length: count }, (_, i) => ({
      route_id: routeId, bucket_type: bucket, bucket_start: new Date(last - i * step).toISOString(),
      raw_in_bytes: bytes * (2 + i % 3), raw_out_bytes: bytes * (8 + i % 5),
      billed_bytes: bytes * 20, wire_bytes: bytes * 18,
    }));
    return Promise.resolve(Response.json({ data: { items, page: 1, per_page: 200, total: count } }));
  };
}

test('Studio default dashboard uses directional samples, reusable ranges and a mobile rail', { timeout: 90_000 }, async t => {
  const { load, evaluate, send, resize, wait, click, screenshot, press } = await accounts(t);
  const id = '931a7c16-0b07-48ba-9166-2393a8421b2d';
  await send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + rollups + ')(' + JSON.stringify(id) + ')' });
  const overview = { '/nodes': nodes, '/routes': [{ id, lifecycle_state: 'active', traffic_used_bytes: 0 }] };
  await resize(1440, 900);
  await load('/dashboard', { overview });
  await wait('document.querySelector(".studio .st-canvas")');
  assert.equal(await evaluate('document.documentElement.dataset.relvoSkin'), 'studio');
  assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('.st-tabs button'), b => b.innerText)"),
    ['24 小时', '7 天', '30 天']);
  const canvas = 'document.querySelector(".st-canvas")';
  const lines = 'document.querySelectorAll(".st-canvas path[stroke]").length';
  assert.equal(await evaluate(lines), 2);
  assert.match(await evaluate(canvas + '.getAttribute("aria-valuetext")'), /下行 8\.0 Mbps 上行 2\.0 Mbps/);
  await screenshot('studio-dashboard');
  const legend = () => evaluate('Array.from(document.querySelectorAll(".st-legend button"), b => b.ariaPressed)');
  await click('.st-legend button:first-child');
  await wait(lines + ' === 1');
  assert.deepEqual(await legend(), ['false', 'true']);
  await click('.st-legend button:nth-child(2)');
  await wait('document.querySelector(".st-legend button:first-child").ariaPressed === "true"');
  assert.deepEqual(await legend(), ['true', 'false']);
  assert.equal(await evaluate(lines), 1);
  await click('.st-legend button:nth-child(2)');
  await wait(lines + ' === 2');
  assert.deepEqual(await legend(), ['true', 'true']);
  await evaluate(canvas + '.focus()');
  await press('End');
  await wait('document.querySelector(".st-tip.flip")');
  await press('ArrowLeft');
  assert.equal(await evaluate(canvas + '.getAttribute("aria-valuenow")'), '47');
  await press('Escape');
  await wait('!document.querySelector(".st-guide")');
  for (const [index, max] of [[2, 6], [3, 29], [1, 48]]) {
    await click('.st-tabs button:nth-child(' + index + ')');
    await wait(canvas + '?.getAttribute("aria-valuemax") === "' + max + '"');
    if (index !== 1) assert.match(await evaluate(canvas + '.getAttribute("aria-valuetext")'), /下行 8 GB 上行 2 GB/);
  }
  await click('.st-tools button[aria-pressed]');
  await wait('document.querySelector(".studio.st-night")');
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  await wait('document.getAnimations().length === 0');
  for (const width of [900, 390, 320]) {
    await resize(width, 844);
    await wait(fits);
    await click('.st-canvas');
    await wait('document.querySelector(".st-tip")');
    assert.ok(await evaluate(`(() => {
      const tip = document.querySelector('.st-tip').getBoundingClientRect();
      const rail = document.querySelector('.st-rail').getBoundingClientRect();
      return tip.left >= 0 && tip.right <= innerWidth && tip.bottom < rail.top;
    })()`), 'tooltip stays above the rail at ' + width);
    if (width === 390) await screenshot('studio-trend-mobile');
  }
  await click('.st-rail a[href$="?view=traffic"]');
  await wait('location.search === "?view=traffic" && document.querySelector(".st-rail a[aria-current]")?.search === "?view=traffic"');
  await click('.st-rail a.st-item[href$="/dashboard"]');
  await wait('!location.search && document.querySelector(".st-trend")');
  await click('.st-profile');
  await wait('document.querySelector("#studio-profile:popover-open .rv-switch")');
  await wait('document.querySelector(".st-profile[aria-expanded=true]") && document.activeElement.closest("#studio-profile")');
  await press('Escape');
  await wait('document.querySelector(".st-profile[aria-expanded=false]:focus")');
  await click('.st-profile');
  await wait('document.querySelector("#studio-profile:popover-open .rv-switch")');
  await click('#studio-profile .rv-switch button:last-child');
  await wait('location.pathname === "/test/portal" && document.querySelector(".pt-layout")');
  assert.ok(await evaluate('!document.querySelector(".st-rail a[href$=nodes], #studio-profile a[href$=users]")'));
});

test('Grid, Orbit and Flux retain their navigation, responsive overview and live chart controls', { timeout: 90_000 }, async t => {
  const { load, evaluate, send, resize, wait, click, screenshot, press } = await accounts(t);
  const id = '931a7c16-0b07-48ba-9166-2393a8421b2d';
  await send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + rollups + ')(' + JSON.stringify(id) + ',true)' });
  const first = { ...nodes[0], latitude: 35.69, longitude: 139.69, country_code: 'JP' };
  const overview = {
    '/nodes': [first, ...nodes.slice(1)],
    '/routes': [{ id, remark: 'Web gateway', lifecycle_state: 'active', traffic_used_bytes: 0, protocol: 'tcp',
      pinned_ingress_node_id: first.id, listen_port_start: 8080, targets: [{ host: 'example.com', port: 443 }] }],
    ['/traffic/nodes/' + first.id + '/rollups']: [{
      bucket_type: 'day', bucket_start: new Date().toISOString(), node_id: first.id,
      nic_tx_bytes: 300_000_000, nic_rx_bytes: 120_000_000, counted_quota_bytes: 300_000_000,
    }],
  };
  for (const [skin, content] of [['grid', '.rg-dashboard'], ['orbit', '.orbit-hero'], ['flux', '.fx-grid']]) {
    await resize(1440, 900);
    const script = await send('Page.addScriptToEvaluateOnNewDocument', { source: "localStorage.setItem('relvo.skin', '" + skin + "')" });
    await load('/dashboard', { overview, locale: 'en' });
    await send('Page.removeScriptToEvaluateOnNewDocument', script);
    await wait('document.querySelector("' + content + '")');
    await wait(fits);
    await screenshot(skin + '-overview');
    if (skin === 'grid') {
      await wait('document.querySelectorAll(".rg-plot path").length === 48');
      await click('.rg-ranges button:first-child');
      await wait('document.querySelector(".rg-ranges button:first-child[aria-pressed=true]")');
      await wait('document.querySelector(".rg-rate").innerText.includes("10.0")');
      assert.deepEqual(await evaluate('Array.from(document.querySelectorAll(".rg-subtotals strong"), el => el.innerText)'),
        ['2.00', '8.00']);
      await evaluate('document.querySelector(".rg-plot").focus()');
      await press('End');
      assert.match(await evaluate('document.querySelector(".rg-value").innerText'), /10\.0 Mbps/);
      await press('ArrowLeft');
      assert.match(await evaluate('document.querySelector(".rg-value").innerText'), /12\.0 Mbps/);
      await press('Escape');
      await wait('document.querySelector(".rg-value").innerText.startsWith("Peak")');
      await click('.rg-type');
      await wait('document.querySelector(".rg-plot rect")');
      await click('.rg-ranges button:nth-child(2)');
      await wait('document.querySelector(".rg-ranges button:nth-child(2)[aria-pressed=true]")');
      await click('.rg-ranges button:last-child');
      await wait('document.querySelectorAll(".rg-plot rect").length === 7');
      await click('.rg-stat[aria-expanded=false]');
      await wait('document.querySelector(".rg-sessions")');
    }
    if (skin === 'orbit') {
      await wait('document.querySelectorAll(".orbit-chart path[stroke]").length === 2');
      await wait('document.querySelector(".orbit-place")?.title === "Tokyo"');
      await wait('document.querySelector(".orbit-ranking button")?.title === "Tokyo"');
      await click('.orbit-period button:first-child');
      await wait('document.querySelector(".orbit-period button:first-child[aria-pressed=true]")');
      await evaluate('document.querySelector(".orbit-inspect").focus()');
      await press('End');
      await wait('document.querySelector(".orbit-inspect aside")');
      await press('Escape');
      await wait('!document.querySelector(".orbit-inspect aside")');
    }
    if (skin === 'flux') {
      await wait('document.querySelector(".fx-list").innerText.includes("Web gateway")');
      await wait('document.querySelector(".fx-bars[role=slider][tabindex] i")');
      assert.equal(await evaluate('document.querySelectorAll(".fx-bars [tabindex]").length'), 0);
      await click('.fx-use .fx-title button:first-child');
      await wait('document.querySelectorAll(".fx-bars i").length === 7');
      await evaluate('document.querySelector(".fx-bars").focus()');
      await press('Home');
      await wait('document.querySelector(".fx-bars").getAttribute("aria-valuenow") === "0"');
      const value = 'document.querySelector(".fx-bars").getAttribute("aria-valuetext")';
      const first = await evaluate(value);
      assert.match(first, /\d{4}-\d\d-\d\d UTC · [\d,]+ B/);
      await press('ArrowRight');
      await wait('document.querySelector(".fx-bars").getAttribute("aria-valuenow") === "1"');
      assert.notEqual(await evaluate(value), first);
      await click('.fx-list .fx-switch button:last-child');
      await wait('!document.querySelector(".fx-list [role=switch]")');
      await click('.fx-list .fx-switch button:nth-child(2)');
      await wait('document.querySelector(".fx-list [role=switch][aria-checked=true]")');
    }
    for (const width of [1080, 768, 390, 320]) {
      await resize(width, 844);
      await wait(fits);
      if (width === 390) await screenshot(skin + '-mobile');
    }
    if (skin === 'grid') {
      await click('.rg-stat:last-child');
      await wait('location.search === "?view=traffic" && document.querySelector(".ov-plot")');
    } else {
      const menu = skin === 'orbit' ? '.orbit-menu' : '.fx-menu';
      await click(menu);
      await wait('document.querySelector("' + menu + '").getAttribute("aria-expanded") === "true"');
      await press('Escape');
      await wait('document.querySelector("' + menu + '").getAttribute("aria-expanded") === "false"');
    }
    await wait(fits);
  }
});
