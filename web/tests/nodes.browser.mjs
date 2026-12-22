// Built panel on an ephemeral loopback origin. All node data and receipts are synthetic.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { chrome } from './panels-chrome.mjs';

const nodeId = '33333333-3333-4333-8333-333333333333';
const user = '11111111-1111-4111-8111-111111111111';
const page = (items, number = 1, per_page = 200, total = items.length) =>
  ({ data: { items, page: number, per_page, total } });
function standard(path) {
  if (path.endsWith('/settings/agent')) return { data: { host: 'agent.example.com', port: 9443, configured: true, suggested_ip: null } };
  if (path.endsWith('/auth/me')) return { data: { user_id: user, role: 'super_admin', auth_method: 'cookie-session',
    tenant_id: user, scopes: ['system.admin', 'diag:run', 'speedtest:run'] } };
  if (path.endsWith('/capabilities')) return { data: { capabilities: ['routes.create'] } };
  return page([]);
}
const selector = value => 'document.querySelector(' + JSON.stringify(value) + ')';
function controls({ run, wait, click }) {
  const fill = async (id, value) => {
    await wait(selector(id));
    await run(`((el) => {
      Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value").set.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event(el.tagName === "SELECT" ? "change" : "input", {bubbles:true}));
    })(${selector(id)})`);
  };
  const ready = async () => {
    await wait('document.querySelector("dialog:modal") && document.querySelector("dialog:modal").getAnimations().length === 0');
    await wait('[...document.querySelectorAll("dialog:modal .rv-panel-body")].every(e => e.scrollWidth <= e.clientWidth)');
  };
  return { fill, ready, save: () => click('button[form="node-editor"]') };
}

test('manual listener saves a bare host and an integer port', async t => {
  const changes = [];
  const browser = await chrome(t, (path, _, method, body) => {
    if (path.endsWith('/nodes') && method === 'POST') {
      const request = JSON.parse(body);
      changes.push(request);
      return { data: { ...request, id: nodeId, origin: 'local', status: 'offline', config_version: 1 } };
    }
    return standard(path);
  });
  const { click, visit, wait } = browser;
  const { fill, ready, save } = controls(browser);
  const submit = async () => {
    await wait('!document.querySelector("dialog:modal").getAnimations({subtree:true})' +
      '.some(a=>a.effect.getTiming().iterations!==Infinity)');
    await save();
  };
  await visit('/nodes?create=1', '#node-name');
  await ready();
  await fill('#node-name', 'Manual listener');
  await click('#node-editor > .net-section > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await click('.net-modes label:has(input[value=manual])');
  await fill('#node-tunnel-addr', 'edge.example.test');
  await fill('#node-tunnel-port', '25');
  await submit();
  await wait('document.querySelector("#node-tunnel-port")?.ariaInvalid === "true"');
  assert.equal(changes.length, 0);
  await fill('#node-tunnel-port', '8443');
  await click('details:has(#listener-wss).net-listener > summary');
  await fill('#listener-wss', '8443');
  await submit();
  await wait('document.querySelector("#listener-wss")?.ariaInvalid === "true"');
  assert.equal(changes.length, 0);
  await fill('#listener-wss', '8444');
  await submit();
  await wait('!document.querySelector("#node-editor")');
  assert.deepEqual(changes.map(request => request.tunnel_endpoint), [{
    addr: 'edge.example.test', port: 8443,
    tunnel_listens: [{ scheme: 'wss', addr: 'edge.example.test', port: 8444 }],
  }]);
});

for (const [locale, width] of [['zh', 360], ['en', 1360]]) {
  test('managed setup, explicit client address and manual sync in ' + locale, { timeout: 45_000 }, async t => {
    const changes = [];
    let node;
    let tokens = 0;
    const browser = await chrome(t, (path, query, method, body) => {
      if (path.endsWith('/nodes') && method === 'GET') return page(node ? [node] : [], 1, Number(query.get('per_page')));
      if (path.endsWith('/nodes/' + nodeId) && method === 'GET') return { data: node };
      if (path.endsWith('/enroll-token')) {
        tokens++;
        return { data: { token: 'fixture-only', install_command: "fixture --tunnel-tls-listen '0.0.0.0:23100'",
          expires_at: new Date(Date.now() + 900000).toISOString() } };
      }
      if (path.endsWith('/nodes') || path.endsWith('/nodes/' + nodeId)) {
        const request = JSON.parse(body);
        changes.push(request);
        node = { id: nodeId, origin: 'local', status: 'offline', config_version: 1, ...node, ...request };
        if (request.tunnel_endpoint?.mode === 'auto_tls') node.tunnel_endpoint = { ...request.tunnel_endpoint, port: 23100 };
        return { data: node };
      }
      return standard(path);
    }, locale);
    const { run, wait, click, width: resize, visit, esc, shot } = browser;
    const { fill, ready, save } = controls(browser);
    await resize(width, 870);
    if (locale === 'en') await visit('/nodes?create=1', '#node-name');
    else {
      await visit('/nodes', '.net-tools .rv-primary');
      await click('.net-tools .rv-primary');
    }
    await ready();
    assert.equal(await run('document.querySelectorAll("#node-editor input:not([type=radio])").length > 0'), true);
    await fill('#node-name', 'Node One');
    await fill('#node-tunnel-addr', '10.1.2.3');
    assert.equal(await run(selector('#node-share-address') + '.disabled'), true);
    await fill('#node-tunnel-addr', 'edge.example.com:18888');
    await save();
    await wait('document.activeElement.id === "node-tunnel-addr"');
    assert.equal(changes.length, 0);
    await fill('#node-tunnel-addr', 'edge.example.com');
    await wait('!' + selector('#node-share-address') + '.disabled');
    await click('#node-share-address');
    await wait(selector('#node-public') + '.value === "edge.example.com"');
    await fill('#node-tunnel-addr', '10.1.2.3');
    await click('#node-editor > .net-section > summary');
    await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
    await click('#node-editor details details:has(#node-pool) > summary');
    await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
    await fill('#node-pool', '23000-23007,23100');
    await shot('node-setup-' + locale);
    await save();
    await wait(selector('dialog .net-listener bdi') + '?.textContent === "10.1.2.3:23100"');
    await wait('!location.search.includes("create=") && !document.querySelector("#node-editor")');
    await ready();
    assert.deepEqual(changes[0].tunnel_endpoint, { mode: 'auto_tls', addr: '10.1.2.3' });
    assert.deepEqual(changes[0].public_addrs, ['edge.example.com']);
    assert.deepEqual(changes[0].listen_ips, []);
    assert.equal(changes[0].ed25519_pubkey, '');
    assert.equal(changes[0].port_pool_spec, '23000-23007,23100');
    await wait('document.querySelector("dialog code")?.innerText.includes("0.0.0.0:23100")');
    assert.equal(tokens, 1);
    assert.match(await run('document.querySelector("dialog").innerText'), /agent.example.com:9443/);
    assert.deepEqual(await run('Array.from(document.querySelectorAll("dialog code"), e => e.textContent)'),
      ["fixture --tunnel-tls-listen '0.0.0.0:23100'", 'fixture-only']);
    assert.match(await run('document.querySelector("dialog").innerText'), locale === 'zh' ? /等终端提示/ : /when prompted/);
    await run('navigator.clipboard.writeText = async text => { window.copied = text }');
    await click('dialog button:has(.lucide-copy)');
    await wait('window.copied === document.querySelector("dialog code")?.textContent');
    await click('dialog .net-copy');
    await wait('window.copied === "fixture-only"');
    await shot('agent-install-' + locale);
    node.ed25519_pubkey = 'a'.repeat(64);
    await click('dialog button:has(.lucide-refresh-cw)');
    await wait('document.querySelector("#enroll-form [role=status]")?.innerText.includes("agent.example.com:9443")');
    assert.equal(await run('!!document.querySelector("dialog code,dialog button[form=enroll-form]")'), false);
    await ready();
    node.status = 'online';
    await click('dialog button:has(.lucide-refresh-cw)');
    await wait('document.querySelector("dialog [data-status=online]")');
    await click('dialog button:has(.lucide-route)');
    await wait('location.pathname.endsWith("/routes") && (location.search.includes("create=1") || document.querySelector("dialog:modal"))');
    assert.equal(await run('document.body.innerText.includes("fixture-only")'), false);

    // An existing enrolled node with no endpoint needs local configuration, not another registration.
    node.tunnel_endpoint = null;
    await visit('/nodes?edit=' + nodeId, '#node-tunnel-addr');
    await ready();
    assert.equal(await run(selector('#node-public') + '.value'), 'edge.example.com');
    await fill('#node-tunnel-addr', 'fd12:3456::8');
    await save();
    await wait('document.querySelector(".net-listener details")');
    await ready();
    assert.deepEqual(changes[1].tunnel_endpoint, { mode: 'auto_tls', addr: 'fd12:3456::8' });
    assert.equal(Object.hasOwn(changes[1], 'ed25519_pubkey'), false);
    assert.equal(await run('!!document.querySelector("button[form=enroll-form]")'), false);
    await click('.net-listener summary');
    await wait('document.querySelector(".net-listener pre")?.textContent.includes("[::]:23100")');
    await shot('node-sync-' + locale);
    await esc();
    await wait('!document.querySelector("dialog:modal") && !location.search.includes("edit=")');
    assert.equal(tokens, 1);
  });
}

test('diagnostics can page and search without accepting a stale result', async t => {
  const second = '22222222-2222-4222-8222-222222222222';
  let slow = false;
  const browser = await chrome(t, async (path, params) => {
    if (!path.endsWith('/nodes')) return standard(path);
    const q = params.get('q');
    const number = Number(params.get('page'));
    if (q === 'slow') { slow = true; await delay(600); }
    const extra = q === 'new' || number === 2;
    return page([{ id: extra ? second : nodeId, status: 'online', name: extra ? 'New' : 'Original',
      tunnel_endpoint: { mode: 'auto_tls', addr: extra ? 'new.example.com' : 'old.example.com', port: 21000 } }],
    number, 200, q ? 1 : 201);
  });
  const { run, wait, visit, click } = browser;
  const { fill } = controls(browser);
  await visit('/diag', '#diag-segment-node-next');
  await click('#diag-segment-node-next');
  await wait('document.querySelector("#diag-segment-node option:last-child")?.text === "New · Online"');
  await fill('#diag-segment-node', second);
  await wait('document.querySelector("#diag-segment-node").value === ' + JSON.stringify(second));
  await fill('#diag-segment-node-q', 'slow');
  await click('#diag-segment-node-search');
  await wait('!document.querySelector("#diag-segment-node").value');
  await fill('#diag-segment-node-q', 'new');
  await click('#diag-segment-node-search');
  await wait('document.querySelector("#diag-segment-node option:last-child")?.value === ' + JSON.stringify(second));
  await fill('#diag-segment-node', second);
  await delay(700);
  assert.equal(slow, true);
  assert.equal(await run('document.querySelector("#diag-segment-node").value'), second);
});

for (const locale of ['zh', 'en']) {
  test('enrollment follows the current node and ignores late receipts in ' + locale, { timeout: 35_000 }, async t => {
    const endpoint = { mode: 'auto_tls', addr: '10.1.2.3', port: 23100 };
    const node = { id: nodeId, name: 'Fixture', origin: 'local', status: 'offline',
      ed25519_pubkey: '', tunnel_endpoint: endpoint, config_version: 1, listen_ips: [], public_addrs: [],
      reserved_ports: '', port_pool_spec: '23000-23100', billing_reset_day: 1, billing_timezone: 'UTC',
      node_billing_direction: 'both_sum', over_limit_action: 'pause' };
    let issued = 0;
    const release = Promise.withResolvers();
    t.after(() => release.resolve());
    const browser = await chrome(t, async (path, params) => {
      if (path.endsWith('/nodes')) return page([node], 1, Number(params.get('per_page')));
      if (path.endsWith('/nodes/' + nodeId)) return { data: node };
      if (path.endsWith('/enroll-token')) {
        const sequence = ++issued;
        const host = endpoint.addr.includes(':') ? '[::]' : '0.0.0.0';
        if (sequence === 2) await release.promise;
        return { data: { token: 'fixture-only-' + sequence, install_command: 'demo ' + host + ':23100',
          expires_at: new Date(Date.now() + 60000).toISOString() } };
      }
      return standard(path);
    }, locale);
    const { wait, visit, click, run, width } = browser;
    const { ready } = controls(browser);
    const issue = 'button[form="enroll-form"]';
    const refresh = 'dialog button:has(.lucide-refresh-cw)';
    await width(locale === 'zh' ? 360 : 1280, 880);
    await visit('/nodes', '.net-actions .net-action-text');
    await click('.net-actions .net-action-text');
    await wait(selector(issue) + ' && !' + selector(issue) + '.disabled');
    await ready();
    await click(issue);
    await wait('document.querySelector("dialog code")?.innerText.includes("0.0.0.0:23100")');
    endpoint.addr = 'fd12:3456::8';
    await click(refresh);
    await wait(selector('#enroll-form .net-listener bdi') + '?.textContent === "[fd12:3456::8]:23100"');
    await ready();
    assert.equal(await run('!!document.querySelector("dialog code,dialog .lucide-copy")'), false);
    assert.match(await run('document.querySelector("#enroll-form [role=alert]").innerText'), locale === 'zh' ? /重新生成/ : /Generate/);
    await click(issue);
    await wait(selector(issue) + '.disabled');
    for (let i = 0; i < 40 && issued !== 2; i++) await delay(25);
    assert.equal(issued, 2);
    endpoint.addr = 'fd12:3456::9';
    await click(refresh);
    await wait(selector('#enroll-form .net-listener bdi') + '?.textContent === "[fd12:3456::9]:23100"');
    await ready();
    await click(issue);
    await wait('document.querySelector("dialog").innerText.includes("fixture-only-3")');
    release.resolve();
    await delay(250);
    assert.equal(await run('document.querySelector("dialog code").innerText'), 'demo [::]:23100');
    assert.ok(await run('document.querySelector("dialog").innerText.includes("fixture-only-3")'));
    assert.doesNotMatch(await run('document.body.innerText + JSON.stringify(localStorage) + JSON.stringify(sessionStorage)'), /fixture-only-[12]/);
  });
}

test('dashboard shortcuts, progressive disclosure and node actions', async t => {
  const node = { id: nodeId, name: 'Demo node', status: 'online', origin: 'local', config_version: 1,
    ed25519_pubkey: 'registered', billing_reset_day: 1, billing_timezone: 'UTC',
    tunnel_endpoint: { mode: 'auto_tls', addr: 'edge.example.com', port: 23001 } };
  const browser = await chrome(t, (path, query) => {
    if (path.endsWith('/nodes')) return page([node], 1, Number(query.get('per_page')));
    return standard(path);
  }, 'zh');
  const { wait, run, visit, click, esc, width } = browser;
  const { fill, ready, save } = controls(browser);
  await width(375, 800);
  await visit('/nodes?create=1', '#node-name');
  await ready();
  assert.deepEqual(await run('[...document.querySelectorAll("#node-editor input")].filter(el=>el.checkVisibility()).map(el=>el.id)'),
    ['node-name', 'node-tunnel-addr']);
  await fill('#node-name', 'Example');
  await fill('#node-tunnel-addr', 'edge.example.com');
  await click('#node-editor > .net-section > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await click('#node-editor details details:has(#node-pool) > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await fill('#node-pool', '70000');
  await click('#node-editor details details:has(#node-pool) > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await click('#node-editor > .net-section > summary');
  await wait('!document.querySelector("#node-editor").getAnimations({subtree:true}).length');
  await save();
  await wait('document.activeElement.id === "node-pool" && document.activeElement.checkVisibility()');
  await esc();
  await wait('!location.search && !document.querySelector("dialog[open]")');
  await click('.net-actions [popovertarget]');
  await wait('document.querySelector(".net-menu:popover-open")');
  await click('.net-menu:popover-open a[href$="/diag"]');
  await wait('document.querySelector("#diag-reach-node")?.value === ' + JSON.stringify(node.id));
  assert.equal(await run('document.getElementById("diag-reach-timeout").checkVisibility()'), false);
  await visit('/nodes?tab=groups&create=1', '#group-name');
  await ready();
  assert.equal(await run('document.getElementById("group-role").value'), 'ingress');
  await esc();
  await wait('location.search === "?tab=groups" && !document.querySelector("dialog[open]")');
});

for (const locale of ['zh', 'en']) {
  test('first node setup checks and saves an independent Agent host in ' + locale, { timeout: 35_000 }, async t => {
    let settings = { configured: false, host: '', port: 9443, alternates: [], suggested_ip: '203.0.113.10' };
    const writes = [];
    const browser = await chrome(t, (path, params, method, body) => {
      if (path.endsWith('/auth/security-settings')) return { data: {
        registration_mode: 'admin_only', invite_ttl_hours: 24, alert_smtp_port: 587,
        alert_smtp_enabled: false, alert_tg_enabled: false, alert_webhook_enabled: false,
      } };
      if (path.endsWith('/settings/agent/check')) {
        const value = JSON.parse(body);
        writes.push([method, value]);
        return { data: { ...settings, ...value } };
      }
      if (path.endsWith('/settings/agent')) {
        if (method === 'PUT') {
          const value = JSON.parse(body);
          writes.push([method, value]);
          settings = { ...settings, ...value, configured: true };
        }
        return { data: settings };
      }
      return standard(path);
    }, locale);
    const { run, wait, click, visit, width, shot } = browser;
    const { fill, ready } = controls(browser);
    await width(locale === 'zh' ? 360 : 1280, 820);
    await visit('/nodes?create=1', 'dialog:modal .rv-primary');
    await ready();
    assert.equal(await run('!!document.querySelector("#node-editor")'), false);
    await click('dialog:modal .rv-primary');
    await wait('document.querySelector("#agent-host")?.value === "203.0.113.10"');
    assert.equal(await run('document.querySelector("#agent-port").value'), '9443');
    assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'), true);
    await fill('#agent-host', 'https://bad.example');
    await wait('document.querySelector("#agent-check").disabled');
    settings.suggested_ip = '2001:db8::42';
    await click('#agent-detect');
    await wait('document.querySelector("#agent-settings")?.innerText.includes("[2001:db8::42]:9443")');
    await fill('#agent-host', 'direct.example.com');
    await fill('#agent-port', '8990');
    await click('#agent-add-alternate');
    await fill('#agent-alternate-0', 'DIRECT.example.com');
    await wait('document.querySelector("#agent-check").disabled');
    await fill('#agent-alternate-0', 'fallback.example.com');
    await click('#agent-add-alternate');
    await fill('#agent-alternate-1', '2001:db8::7');
    await fill('#agent-alternate-1-port', '9555');
    await click('#agent-alternate-1-up');
    await wait('document.querySelector("#agent-alternate-0").value === "2001:db8::7"');
    await click('#agent-add-alternate');
    await click('#agent-alternate-2-remove');
    assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'), true);
    await click('#agent-check');
    await wait('document.querySelector("#agent-settings [role=status]")');
    await shot('agent-settings-' + locale);
    const address = { host: 'direct.example.com', port: 8990, alternates: [
      { host: '2001:db8::7', port: 9555 }, { host: 'fallback.example.com', port: 8990 },
    ] };
    assert.deepEqual(writes, [['POST', address]]);
    await click('#agent-settings button[type=submit]');
    await wait('document.querySelector("#agent-settings a[href*=nodes]")');
    assert.deepEqual(writes, [['POST', address], ['PUT', address]]);
    await fill('#agent-port', '8991');
    await click('#agent-settings button[type=submit]');
    await wait('document.querySelector("#agent-settings [role=alert]")?.textContent.includes("direct.example.com:8990")');
    assert.equal(writes.length, 2);
    await click('#agent-settings button[type=submit]');
    await wait('document.querySelector("#agent-settings a[href*=nodes]")');
    assert.deepEqual(writes.at(-1), ['PUT', { ...address, port: 8991 }]);
    await click('#agent-settings a[href*=nodes]');
    await wait('document.querySelector("#node-editor")');
    await ready();

    // A saved listener that could not bind on restart can be retried as-is.
    settings.configured = false;
    await visit('/settings?from=nodes', '#agent-settings [role=alert]');
    assert.equal(await run('document.querySelector("#agent-host").value'), address.host);
    assert.equal(await run('document.querySelector("#agent-port").value'), '8991');
    await click('#agent-settings button[type=submit]');
    await wait('document.querySelector("#agent-settings a[href*=nodes]")');
    assert.equal(writes.length, 4);
    assert.deepEqual(writes.at(-1), ['PUT', { ...address, port: 8991 }]);
  });
}

test('expired command is removed and reissue replaces it without caching secrets', async t => {
  const node = { name: 'Test entry', id: nodeId, origin: 'local', status: 'offline', config_version: 1,
    ed25519_pubkey: '', tunnel_endpoint: null, billing_reset_day: 1, billing_timezone: 'UTC',
    node_billing_direction: 'both_sum', over_limit_action: 'pause', listen_ips: [], public_addrs: [] };
  let issued = 0;
  const browser = await chrome(t, (path, query) => {
    if (path.endsWith('/nodes')) return page([node], 1, Number(query.get('per_page')));
    if (path.endsWith('/nodes/' + nodeId)) return { data: node };
    if (path.endsWith('/enroll-token')) {
      const token = 'node-install-fixture-' + ++issued;
      return { data: { token, install_command: 'demo install',
        expires_at: new Date(Date.now() + (issued === 1 ? -1000 : 900000)).toISOString() } };
    }
    return standard(path);
  });
  const { wait, visit, click, run, esc } = browser;
  const { ready } = controls(browser);
  await visit('/nodes', '.net-actions .net-action-text');
  await click('.net-actions .net-action-text');
  await wait('document.querySelector("button[form=enroll-form]:enabled")');
  await ready();
  await click('button[form=enroll-form]');
  await wait('document.querySelector("#regenerate-command:enabled")');
  assert.equal(await run('!!document.querySelector("dialog code")'), false);
  for (const sequence of [2, 3]) {
    await click('#regenerate-command');
    await wait(`document.querySelectorAll("dialog code")[1]?.textContent === "node-install-fixture-${sequence}"`);
    assert.equal(issued, sequence);
  }
  await esc();
  await wait('!document.querySelector("dialog:modal")');
  assert.doesNotMatch(await run('document.body.innerText + JSON.stringify([localStorage, sessionStorage, location.href])'), /node-install-fixture/);
});

const interval = (start, end = start) => ({ start, end });
const ports = {
  members: 3, maintenance: 1, offline: 1,
  pool: [interval(1021, 1028)], reserved: [interval(1022, 1023)], occupied: [interval(1023, 1024)],
  available: [interval(1021), interval(1025, 1028)], automatic: [interval(1025, 1028)],
};
const noPorts = { pool: [], reserved: [], occupied: [], available: [], automatic: [] };
const refresh = 'dialog:modal form button[type=submit]';
const available = '[data-port-kind=available]';
const portRows = async (t, language) => {
  const group = { name: 'North', id: nodeId, role: 'ingress', billing_direction: 'both_sum',
    multiplier_mode: 'ingress_only', multiplier_bps: 10000, overhead_factor_bps: 10000 };
  const requests = [];
  const pending = Promise.withResolvers();
  let snapshot = pending.promise;
  const browser = await chrome(t, async (path, query, method, _, response) => {
    if (path === '/api/v1/node-groups') return page([group, ...['hybrid', 'relay', 'egress'].map((role, index) =>
      ({ ...group, id: nodeId.slice(0, -1) + index, name: role, role }))]);
    if (path !== '/api/v1/node-groups/' + nodeId + '/ports') return standard(path);
    const params = Object.fromEntries(query);
    requests.push([method, params]);
    const data = await snapshot;
    if (typeof data === 'number') {
      response.statusCode = data;
      return { code: 'FORBIDDEN', message: 'untrusted server text', details: {}, request_id: user };
    }
    return { data: { group_id: nodeId, ...params, ...data } };
  }, language);
  const { visit, width, wait, click, run } = browser;
  if (language === 'zh') await width(320, 720);
  await visit('/nodes?tab=groups', '.net-actions[aria-label=North] [popovertarget]');
  const title = language === 'zh' ? '可用端口' : 'Available ports';
  const item = 'button[title="' + title + '"]';
  assert.equal(await run('document.querySelectorAll(' + JSON.stringify(item) + ').length'), 2);
  assert.equal(requests.length, 0);
  await click('.net-actions[aria-label=North] [popovertarget]');
  await click('.net-menu:popover-open ' + item);
  await wait('document.querySelector("dialog:modal [role=status]") && !document.querySelector("[data-port-kind]")');
  pending.resolve(ports);
  snapshot = ports;
  await wait('document.querySelector("[data-port-kind=available] strong")?.textContent === "5"');
  await controls(browser).ready();
  return { ...browser, ...controls(browser), requests, setData: data => { snapshot = data; } };
};

test('group port inventory shows exact sets, overlapping exclusions and changed address on mobile', async t => {
  const { run, fill, wait, click, shot, requests, setData } = await portRows(t, 'zh');
  assert.deepEqual(await run('Array.from(document.querySelectorAll("[data-port-kind] strong"), el => el.textContent)'),
    ['5', '4', '8', '2', '2']);
  await fill('#group-port-number', '1023');
  await wait('document.querySelector("dialog output").textContent === "已保留且已占用"');
  await shot('group-ports-zh-mobile');
  await click('[data-port-kind=occupied] summary');
  await wait('document.querySelector("[data-port-kind=occupied] details[open] li").textContent === "1023–1024"');
  await wait('!document.querySelector("dialog:modal").getAnimations({subtree:true}).length');
  await shot('group-ports-zh-occupied');
  await fill('#group-port-number', '1021');
  await wait('document.querySelector("dialog output").textContent === "仅可手动指定"');
  await fill('#group-port-ip', '2001:db8::5');
  await wait('!document.querySelector("[data-port-kind]")');
  await fill('#group-port-protocol', 'tcp_udp');
  setData({ ...ports, members: 2, occupied: ports.pool, available: [], automatic: [] });
  await click(refresh);
  await wait('document.querySelector("dialog").innerText.includes("没有可用端口")');
  assert.match(await run('document.querySelector("dialog").innerText'), /没有能提供服务的在线成员/);
  assert.deepEqual(requests, [['GET', { protocol: 'tcp', listen_ip: '0.0.0.0' }],
    ['GET', { protocol: 'tcp_udp', listen_ip: '2001:db8::5' }]]);
  assert.ok(await run('document.querySelector("dialog .rv-panel-body").scrollWidth <= document.querySelector("dialog .rv-panel-body").clientWidth'));
});

test('group port refresh clears stale data on denial, errors, empty membership and empty intersection', async t => {
  const { run, wait, fill, click, shot, setData, requests } = await portRows(t, 'en');
  await shot('group-ports-en');
  for (const [data, text] of [
    [403, 'read access'], [500, 'Could not confirm'], [422, 'IPv4 or IPv6'],
    [{ ...noPorts, members: 0, maintenance: 0, offline: 0 }, 'Add a member'],
    [{ ...ports, ...noPorts }, 'no ports in common'],
  ]) {
    setData(data);
    await click(refresh);
    await wait('document.querySelector("dialog").innerText.includes(' + JSON.stringify(text) + ')');
    assert.equal(await run('!!document.querySelector("[data-port-kind]")'), false);
    assert.doesNotMatch(await run('document.querySelector("dialog").innerText'), /untrusted server text/);
  }
  const many = Array.from({ length: 13 }, (_, i) => interval(2000 + i * 2));
  setData({ ...ports, pool: many, reserved: [], occupied: [], available: many, automatic: many });
  await fill('#group-port-protocol', 'udp');
  await wait('document.querySelector("[data-port-kind=available] strong")?.textContent === "13"');
  await click(available + ' button[aria-label="Next page"]');
  await wait('document.querySelector("[data-port-kind=available] li").textContent === "2024"');
  assert.deepEqual(requests.at(-1), ['GET', { protocol: 'udp', listen_ip: '0.0.0.0' }]);
});

for (const group of [true, false]) {
  const kind = group ? 'group' : 'node';
  test('double submit creates only one ' + kind + ' and allows retry on failure', async t => {
    const path = group ? '/node-groups' : '/nodes';
    const writes = [];
    let reject = true;
    const browser = await chrome(t, (url, _, method, body, res) => {
      if (method !== 'POST' || !url.endsWith(path)) return standard(url);
      const draft = JSON.parse(body);
      writes.push(draft);
      if (reject) {
        res.statusCode = 409;
        return { code: 'CONFLICT', message: 'retry' };
      }
      res.statusCode = 201;
      return { data: { ...draft, id: nodeId, origin: 'local', status: 'offline', config_version: 1 } };
    });
    const { fill, ready } = controls(browser);
    const { visit, run, wait } = browser;
    const form = '#' + kind + '-editor';
    await visit(group ? '/nodes?tab=groups&create=1' : '/nodes?create=1', form);
    await ready();
    const twice = () => run('((form) => { form.requestSubmit(); form.requestSubmit(); })(' + selector(form) + ')');
    await twice();
    await wait(selector('#' + kind + '-name') + '.ariaInvalid === "true"');
    assert.deepEqual(writes, []);
    await fill('#' + kind + '-name', 'Example');
    if (group) {
      await run('window.confirm = () => { window.declined = true; return false; }');
      await fill('#group-mult-bps', '0');
      await twice();
      await wait('window.declined === true');
      assert.deepEqual(writes, []);
      await fill('#group-mult-bps', '10000');
    }
    if (!group) await fill('#node-tunnel-addr', 'edge.example.com');
    await twice();
    await wait('document.querySelector("dialog [role=alert]") && document.querySelector("dialog button[type=submit]:enabled")');
    assert.equal(writes.length, 1);
    assert.equal(writes[0].name, 'Example');
    reject = false;
    await twice();
    await wait('!' + selector(form));
    assert.deepEqual(writes, [writes[0], writes[0]]);
  });
}
