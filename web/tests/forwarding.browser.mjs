// npm run build && CHROME_PATH=/path/to/chrome node --test tests/forwarding.browser.mjs
// Optionally point PANEL_SHOTS at an existing directory for the operator views.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { alternate, entry, exit, fixture, managedFixture, ingress, relay } from './forwarding.fixture.mjs';

const manager = '.rt-actions button:has(.lucide-network)';
const primary = 'dialog:modal > .rv-panel-foot .rv-primary';
const picker = '.rt-path-picker select';
const tunnel = '经首尔到东京';
const host = '#target-0-host';
const port = '#target-0-port';
const link = 'https://demo-user:demo-pass@docs.example.com:443/demo-path?token=demo-key#demo-label';
const proxy = 'socks5://demo-user:demo-pass@docs.example.com:443?auth=demo-key#demo-label';
const privateData = /demo-(user|pass|key|path|label)/;
const field = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';

async function notify(browser, templates) {
  const key = templates.user_id + '.' + templates.workspace_id;
  await browser.run(`(() => {
    const channel = new BroadcastChannel('relvo.templates.changed');
    channel.postMessage('${key}');
    channel.close();
  })()`);
}

function controls({ run, wait, click, shot, send }) {
  const present = selector => wait(field(selector));
  const closed = () => wait('!document.querySelector("dialog:modal")');
  const value = (selector, expected) => wait(field(selector) + '?.value === ' + JSON.stringify(expected));
  const settled = () => wait(`[...document.querySelectorAll('dialog:modal')].every(panel =>
    panel.getAnimations({ subtree: true }).every(a => a.effect.getTiming().iterations === Infinity))`);
  async function press(selector) {
    await present(selector + ':enabled');
    await settled();
    await click(selector);
  }
  async function expand(selector) {
    await present(selector + ' > summary');
    await settled();
    await click(selector + ' > summary');
    await present(selector + '[open]');
    await settled();
  }
  async function choose(selector, next) {
    const option = selector + ' option[value=' + JSON.stringify(next) + ']';
    await present(option + ':enabled');
    await press(selector);
    await present(selector + ':open');
    await click(option);
    await value(selector, next);
  }
  async function enter(selector, text) {
    await press(selector);
    await run('document.activeElement.select()');
    await send('Input.insertText', { text });
    await value(selector, text);
  }
  async function paste(selector, text) {
    await press(selector);
    // Exercise the browser's paste handler without accessing the host clipboard.
    assert.ok(await run(`(() => {
      const data = new DataTransfer();
      data.setData('text/plain', ${JSON.stringify(text)});
      return !document.activeElement.dispatchEvent(new ClipboardEvent('paste', {
        clipboardData: data, bubbles: true, cancelable: true,
      }));
    })()`), selector + ' handles pasted data before browser insertion');
    await clean();
  }
  async function clean() {
    assert.doesNotMatch(await run(`[document.body.outerHTML, JSON.stringify(localStorage), JSON.stringify(sessionStorage),
      ...Array.from(document.querySelectorAll('input,textarea'), el => el.value)].join(' ')`), privateData);
  }
  async function checkPanel(name) {
    await settled();
    assert.ok(await run(`(() => {
      const dialog = document.querySelector('dialog:modal');
      const body = dialog.querySelector('.rv-panel-body');
      const footer = dialog.querySelector('.rv-panel-foot').getBoundingClientRect();
      const button = dialog.querySelector('.rv-panel-foot .rv-primary');
      const box = button.getBoundingClientRect();
      return document.documentElement.scrollWidth <= innerWidth && body.scrollWidth <= body.clientWidth
        && dialog.scrollWidth <= dialog.clientWidth && body.getBoundingClientRect().bottom <= footer.top + 1
        && footer.bottom <= innerHeight && button.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2));
    })()`), name + ' fits without horizontal scrolling and has a reachable primary action');
    await shot('flow-' + name);
  }
  return { checkPanel, choose, clean, closed, enter, expand, paste, present, press, value };
}

test('a new rule can add two relays inline, remove the first and reuse the saved path', { timeout: 45_000 }, async t => {
  const { api, creates, templates } = fixture();
  const browser = await chrome(t, api, 'zh');
  const { run, visit, width } = browser;
  const { checkPanel, choose, closed, paste, present, press, value } = controls(browser);
  const preview = () => run("Array.from(document.querySelectorAll('.rt-review bdi'), el => el.textContent)");
  const open = async () => {
    await press('.rt-actions .rt-plus');
    await present('#wiz-entry');
    await value('#rule-exit', '');
    assert.ok(await run("['#wiz-entry', '#rule-exit'].every(id => document.querySelector(id).checkVisibility())"));
  };
  await width(1366, 900);
  await visit('/routes', '.rt-plus');
  await open();
  await choose('#wiz-entry', entry.id);
  await choose('#rule-exit', exit.id);
  // An egress node may serve as a relay. A relay-only node cannot be the exit.
  assert.equal(await run(`document.querySelector('#rule-exit option[value="${relay.id}"]:enabled')`), null);
  await press('.rt-add-relay');
  await choose('#rule-relay-0', alternate.id);
  await press('.rt-add-relay');
  await choose('#rule-relay-1', relay.id);
  await value('#rule-exit', exit.id);
  assert.equal(await run(field('.rt-add-relay')), null);
  assert.deepEqual((await preview()).slice(0, 4), [entry.name, alternate.name, relay.name, exit.name]);
  await width(360, 780);
  await checkPanel('two-relays');
  await press('.rt-path-leg .rv-icon-btn.text-danger');
  await value('#rule-relay-0', relay.id);
  await value('#rule-exit', exit.id);
  assert.equal(await run(field('#rule-relay-1')), null);
  await present('.rt-add-relay');
  await press('.rt-save-path');
  await present(picker + ' option[value^="saved/"]');
  const name = [entry.name, relay.name, exit.name].join(' → ');
  assert.equal(templates.paths.length, 1);
  const [path] = templates.paths;
  assert.equal(path.name, name);
  assert.deepEqual([path.group, path.pin], [ingress.id, entry.id]);
  assert.deepEqual(path.legs.map(leg => leg.nodeId), [relay.id, exit.id]);
  await press('dialog:modal > .rv-panel-foot button:not(.rv-primary)');
  await closed();
  assert.equal(creates.length, 0);

  await width(1366, 900);
  await open();
  await choose(picker, 'saved/' + name);
  await value('#rule-exit', exit.id);
  await paste(host, 'app.example.com:8443');
  assert.deepEqual(await preview(), [entry.name, relay.name, exit.name, 'app.example.com:8443']);
  await press(primary);
  await closed();
  assert.equal(creates.length, 1);
  const [rule] = creates;
  assert.deepEqual([rule.ingress_group_id, rule.pinned_ingress_node_id], [ingress.id, entry.id]);
  assert.deepEqual(rule.hops.map(h => [h.node_id, h.hop_index]), [[relay.id, 0], [exit.id, 1]]);
  assert.deepEqual(rule.targets.map(t => [t.host, t.port]), [['app.example.com', 8443]]);
});

test('admin saves, reuses and edits tunneled rules, then corrects a batch on a narrow screen', { timeout: 90_000 }, async t => {
  const { api, requests, creates, routes, updates, batches, templates, changeTemplates } = fixture();
  const browser = await chrome(t, api, 'zh');
  const { run, visit, width, wait } = browser;
  const { checkPanel, choose, clean, closed, enter, paste, present, press, value } = controls(browser);
  async function reload() {
    await run('window.previousView = true');
    await visit('/routes', manager);
    await wait('!window.previousView');
  }
  await width(1440, 1050);
  await visit('/routes', manager);
  await press(manager);
  await enter('#path-name', tunnel);
  await choose('#path-entry', entry.id);
  await value('#path-group', ingress.id);
  await value('#path-pin', entry.id);
  await choose('#path-leg-0', exit.id);
  await press('.rt-path-chain > button');
  await choose('#path-leg-0', relay.id);
  await value('#path-leg-1', exit.id);
  await checkPanel('tunnel');
  await press(primary);
  await value('#rule-exit', exit.id);
  await press('dialog:modal:has(#rule-exit) > .rv-panel-foot button:not(.rv-primary)');
  await closed();
  assert.equal(routes.length, 0);

  // Reload the production bundle. The chosen override must leave the named path intact.
  await width(1366, 768);
  await reload();
  await press('.rt-actions .rt-plus');
  await choose(picker, 'saved/' + tunnel);
  await value('#rule-exit', exit.id);
  // Simulate a same-name update from another tab. Keep the live draft until
  // the operator explicitly picks the updated version.
  const setTransport = async transport => {
    const next = structuredClone(templates.paths);
    next[0].legs.at(-1).transport = transport;
    next[0].legs.at(-1).automatic = transport === 'tls';
    next[0].legs.at(-1).endpoint = 'tyo.example.com:' + (transport === 'tls' ? 8443 : 9443);
    changeTemplates(next);
    await notify(browser, templates);
  };
  await setTransport('wss');
  await value(picker, 'active');
  assert.match(await run(field(picker) + '.selectedOptions[0].textContent'), /独立副本/);
  await value('#rule-exit-transport', 'tls');
  await choose(picker, 'saved/' + tunnel);
  await value('#rule-exit-transport', 'wss');
  await setTransport('tls');
  await value(picker, 'active');
  await choose(picker, 'saved/' + tunnel);
  await value('#rule-exit-transport', 'tls');
  await choose('#rule-exit', alternate.id);
  await value(picker, 'saved/' + tunnel);
  await enter('#wiz-remark', '文档站点');
  await run("document.querySelector('dialog:modal .rv-panel-body').scrollTop = 0");
  await checkPanel('path-selection');
  await width(1440, 1050);
  await paste(host, 'app.example.com:8443');
  await value(host, 'app.example.com');
  await value(port, '8443');
  await paste(host, 'https://demo-user:demo-pass@docs.example.com:70000');
  await present('#target-0-port-error');
  await value(host, '');
  await value(port, '');
  await press(primary);
  await present('#target-0-host-error');
  assert.equal(routes.length, 0);
  await paste(host, proxy);
  await value(host, 'docs.example.com');
  await value(port, '443');
  await enter(port, '25');
  await press(primary);
  await wait('document.activeElement.id === "target-0-port"');
  await present('#target-0-port-error');
  assert.equal(routes.length, 0);
  await enter(port, '443');
  await wait('!document.querySelector("#target-0-port-error")');
  await controls(browser).expand('.rt-extras');
  await controls(browser).expand('.rt-speed');
  await value('#rate-speed', '0');
  await choose('#rate-speed', '100000000');
  await wait("document.querySelector('.rt-review')?.innerText.includes('100 Mbps')");
  await press('dialog:modal button:has(.lucide-bookmark)');
  await enter('#rate-speed-profiles-name', '办公网络');
  await press('#rate-speed-profiles button');
  await value('#rate-speed', 'profile:办公网络');
  assert.deepEqual(await run("Array.from(document.querySelectorAll('.rt-review bdi'), el => el.textContent)"),
    [entry.name, relay.name, alternate.name, 'docs.example.com:443']);
  await run("document.querySelector('dialog:modal .rv-panel-body').scrollTop = 0");
  await present('.rt-advanced:not([open])');
  await checkPanel('rule');
  await width(390, 844);
  await checkPanel('mobile');
  await press(primary);
  await closed();
  await present('.rt-saved .rt-endpoint button');
  assert.equal(routes.length, 1);
  const first = routes[0];
  assert.equal(first.protocol, 'tcp');
  assert.equal(first.ingress_group_id, ingress.id);
  assert.equal(first.pinned_ingress_node_id, entry.id);
  assert.deepEqual(first.hops.map(h => [h.node_id, h.endpoint, h.hop_index]), [
    [relay.id, relay.tunnel_endpoint.addr + ':' + relay.tunnel_endpoint.port, 0], [alternate.id, alternate.tunnel_endpoint.addr + ':' + alternate.tunnel_endpoint.port, 1],
  ]);
  assert.equal(first.rate_limit.default_rate_bps, 100000000);
  assert.deepEqual(first.targets.map(t => [t.host, t.port]), [['docs.example.com', 443]]);
  assert.match(await run("document.querySelector('.rt-saved .rt-endpoint').innerText"), /edge\.example\.com:20001/);

  await width(1440, 1050);
  await present('.rt-reuse');
  assert.match(await run("document.querySelector('.rt-rule-path').innerText"), /大阪出口/);
  assert.match(await run("document.querySelector('.rt-rule-speed').innerText"), /100 Mbps/);
  await press('.rt-reuse');
  await value('#rule-exit', alternate.id);
  await value('#wiz-remark', '');
  await value('#wiz-port-mode', 'auto');
  await value(host, '');
  await value(port, '');
  await value('#rate-speed', '100000000');
  await paste(host, '[2001:db8::8]:9443');
  await value(host, '2001:db8::8');
  await value(port, '9443');
  await choose('#rate-speed', '0');
  await press(primary);
  await closed();
  assert.equal(routes.length, 2);
  assert.deepEqual(routes[1].hops, first.hops);
  assert.equal(routes[1].rate_limit.default_rate_bps, 0);
  assert.deepEqual(routes[1].targets.map(t => [t.host, t.port]), [['2001:db8::8', 9443]]);
  assert.deepEqual(creates.map(r => [r.listen_port_start, r.listen_port_end, r.matcher_value]), [[0, 0, ''], [0, 0, '']]);

  first.config_revision = 'before-edit';
  await reload();
  await press('.rt-row-actions button:has(.lucide-pencil)');
  await value('#wiz-remark', '文档站点');
  await value(host, 'docs.example.com');
  await choose('#rate-speed', 'custom');
  await enter('#rate-speed-rate', '12.5');
  await press(primary);
  await closed();
  assert.equal(updates.length, 1);
  assert.equal(updates[0].rate_limit.default_rate_bps, 12500000);
  assert.equal(updates[0].expected_config_revision, 'before-edit');
  assert.deepEqual(Object.keys(updates[0]).sort(), ['expected_config_revision', 'rate_limit']);

  first.traffic_used_bytes = 162417;
  await reload();
  await wait("document.querySelector('.rt-rule-speed')?.innerText.includes('12.5 Mbps')");
  assert.doesNotMatch(await run("document.querySelector('.rt-rule-path').innerText"), /出口\s*大阪出口/);
  for (const w of [1440, 1280, 390, 320]) {
    await width(w, 900);
    assert.ok(await run(`(() => {
      const row = document.querySelector('.rt-list tbody tr');
      const oneLine = node => {
        const range = document.createRange();
        range.selectNodeContents(node);
        return range.getClientRects().length === 1;
      };
      const code = row.querySelector('.rt-endpoint code');
      return oneLine(code.firstChild) && oneLine(code.lastChild.firstChild)
        && oneLine(row.querySelector('.rt-rule-speed').lastChild)
        && [...row.querySelectorAll('.rt-traffic-values > span')].every(el => oneLine(el.firstChild))
        && row.getBoundingClientRect().right <= innerWidth;
    })()`), 'address parts, rates and traffic fit at ' + w);
  }
  await width(1440, 1300);
  await press('.rt-actions button:has(.lucide-layers)');
  await choose(picker, 'saved/' + tunnel);
  await value('#rule-exit', exit.id);
  await choose('#batch-rate', 'profile:办公网络');
  await paste('#batch-paste', [link, 'bad.example.com:70000', '[2001:db8::8]:9443'].join('\n'));
  await present('#batch-1-host-error');
  await press(primary);
  assert.equal(batches.length, 0);
  await paste('#batch-1-host', 'app.example.com:25');
  await press(primary);
  await wait('document.activeElement.id === "batch-1-port"');
  await present('#batch-1-port-error');
  assert.equal(batches.length, 0);
  await paste('#batch-1-host', 'app.example.com:8443');
  await value('#batch-1-port', '8443');
  await wait("document.querySelector('.rt-bulk-heading')?.innerText.includes('3 / 3')");
  await run("document.querySelector('dialog:modal .rv-panel-body').scrollTop = 0");
  await checkPanel('batch');
  await width(390, 844);
  await press(primary);
  await present('dialog section[role=status]');
  assert.equal(batches[0].mode, 'best_effort');
  assert.deepEqual(batches[0].items.map(r => r.targets.map(t => [t.host, t.port])),
    [[['docs.example.com', 443]], [['app.example.com', 8443]], [['2001:db8::8', 9443]]]);
  for (const item of batches[0].items) {
    assert.equal(item.protocol, 'tcp');
    assert.equal(item.listen_port_start, 0);
    assert.deepEqual(item.hops.map(h => h.node_id), [relay.id, exit.id]);
    assert.equal(item.rate_limit.default_rate_bps, 100000000);
  }
  await press('dialog:modal .rv-panel-foot button:not(.rv-primary)');
  await value('#batch-0-host', 'app.example.com');
  await press(primary);
  await present('dialog section[role=status]');
  assert.deepEqual(batches[1].items, [batches[0].items[1]]);
  await press(primary);
  await closed();
  await clean();
  assert.doesNotMatch(JSON.stringify(requests), privateData);
});


test('first use gives one actionable setup prompt and no unusable form', { timeout: 30_000 }, async t => {
  const { api } = fixture();
  let haveKeys = false;
  const browser = await chrome(t, (path, ...args) => {
    const result = api(path, ...args);
    if (path.endsWith('/nodes')) {
      result.data.items = result.data.items.map(n => ({
        ...n, ed25519_pubkey: haveKeys ? n.ed25519_pubkey : '', tunnel_endpoint: null, public_addrs: [],
      }));
    }
    if (path.endsWith('/node-groups')) Object.assign(result.data, { items: [], total: 0 });
    return result;
  }, 'zh');
  const { press, present, closed } = controls(browser);
  for (const href of ['/nodes', '/nodes?tab=groups']) {
    await browser.visit('/routes', manager);
    await press(manager);
    await present('dialog:modal [role=status] a[href$=' + JSON.stringify(href) + ']');
    assert.equal(await browser.run("document.querySelectorAll('dialog:modal [role=status]').length"), 1);
    assert.equal(await browser.run("document.querySelectorAll('dialog:modal :is(select, input, .rv-primary)').length"), 0);
    await browser.shot(haveKeys ? 'flow-setup-groups' : 'flow-setup-nodes');
    await press('dialog:modal .rv-panel-foot button');
    await closed();
    haveKeys = true;
  }
});

test('node handoff creates a tunnel by name and pastes a destination without a second step', { timeout: 45_000 }, async t => {
  const { api, creates, groups, batches, updates } = managedFixture();
  const browser = await chrome(t, api, 'en');
  const { run, visit, width, wait } = browser;
  const { choose, press, paste, present, value, closed, checkPanel } = controls(browser);
  await width(320, 720);
  await visit('/routes?open=paths', '#path-entry');
  await choose('#path-entry', entry.id);
  await value('#path-group', groups[0].id);
  await value('#path-pin', entry.id);
  assert.equal(await run(`document.querySelector('#path-leg-0 option[value="${entry.id}"]') === null`), true);
  await choose('#path-leg-0', exit.id);
  const name = entry.name + ' → ' + exit.name;
  await value('#path-name', name);
  await checkPanel('managed');
  assert.deepEqual(await run(`Array.from(document.querySelectorAll('dialog select,dialog input'))
    .filter(el => el.checkVisibility()).map(el => el.id)`), ['path-entry', 'path-leg-0', 'path-name']);
  assert.ok(await run(`document.querySelector('#path-leg-0-transport option[value=wss]').disabled`));
  await press(primary);
  await present(host);
  await wait('location.search === ""');
  await value('#rate-speed', '0');
  await value('#wiz-port-mode', 'auto');
  assert.equal(await run(`document.querySelector('#wiz-port-mode').checkVisibility()`), true);
  await paste(host, 'app.example.com:443');
  await checkPanel('managed-rule');
  await press(primary);
  await closed();
  await present('.rt-saved a[href$="/nodes?edit=' + entry.id + '"]');
  assert.equal(await run(`!!document.querySelector('.rt-saved .rt-endpoint button')`), false);
  assert.equal(creates.length, 1);
  const [first] = creates;
  assert.deepEqual([first.ingress_group_id, first.pinned_ingress_node_id, first.listen_port_start,
    first.listen_port_end, first.rate_limit.default_rate_bps], [groups[0].id, entry.id, 0, 0, 0]);
  assert.deepEqual(first.hops.map(h => [h.node_id, h.scheme, h.endpoint]), [[exit.id, 'tls', '10.20.1.2:23001']]);

  await width(1290, 900);
  await press('.rt-row-actions button:has(.lucide-pencil)');
  await choose('#rule-exit', alternate.id);
  await press(primary);
  await closed();
  assert.equal(updates[0].hops[0].endpoint, '10.20.1.3:23002');

  await press('.rt-actions button:has(.lucide-layers)');
  await choose(picker, 'saved/' + name);
  await value('#rule-exit', exit.id);
  await choose('#rule-exit', alternate.id);
  await paste('#batch-paste', 'one.example:443\ntwo.example:443');
  await press(primary);
  await present('dialog section[role=status]');
  assert.deepEqual(batches[0].items.map(r => r.hops[0].node_id), [alternate.id, alternate.id]);
});

test('missing interconnect address links to the chosen node and concurrent changes require a reload', { timeout: 30_000 }, async t => {
  const { api, nodes, creates, templates, changeTemplates } = managedFixture();
  nodes[1].tunnel_endpoint = null;
  const browser = await chrome(t, api, 'zh');
  const { choose, present, press, value } = controls(browser);
  await browser.visit('/routes?open=paths', '#path-entry');
  await choose('#path-entry', entry.id);
  await choose('#path-leg-0', exit.id);
  await present('.rt-path-leg a[href$="/nodes?edit=' + exit.id + '"]');
  assert.equal(await browser.run(`document.querySelector('#path-leg-0-endpoint').checkVisibility()`), false);
  await press(primary);
  await present('dialog:modal [role=alert]');
  await choose('#path-leg-0', alternate.id);
  await value('#path-name', entry.name + ' → ' + alternate.name);
  changeTemplates([]);
  await notify(browser, templates);
  await browser.wait(`document.querySelector('dialog:modal [role=status]')?.innerText.includes('其他标签页')`);
  await press(primary);
  await browser.wait(`document.querySelector('dialog:modal [role=alert]')?.innerText.includes('其他标签页')`);
  assert.equal(creates.length, 0);
  assert.deepEqual(templates.paths, []);
});

test('the panel is the only path source and a second login sees only its own paths', { timeout: 30_000 }, async t => {
  const { api, nodes, groups, templates, changeTemplates } = managedFixture();
  const path = node => ({
    name: '同名隧道', group: groups[0].id, pin: entry.id, legs: [{
      nodeId: node.id, transport: 'tls', automatic: true,
      endpoint: node.tunnel_endpoint.addr + ':' + node.tunnel_endpoint.port,
    }],
  });
  changeTemplates([path(nodes[1])]);
  const key = 'relvo.paths.v1.' + templates.user_id + '.' + templates.workspace_id;
  const original = JSON.stringify({ version: 1, paths: [path(nodes[2])] });
  let other = false;
  const browser = await chrome(t, (url, ...args) => {
    if (other && url.endsWith('/tunnel-templates')) {
      assert.equal(args[0].get('expected_user_id'), nodes[0].id);
      return { data: { ...templates, user_id: nodes[0].id, paths: [] } };
    }
    const result = api(url, ...args);
    if (other && url.endsWith('/auth/me')) result.data.user_id = nodes[0].id;
    return result;
  }, 'zh');
  const { press, present } = controls(browser);
  await browser.visit('/routes', manager);
  await browser.run(`localStorage.setItem('${key}', ${JSON.stringify(original)}); window.dispatchEvent(new Event('storage'))`);
  await press(manager);
  await present('dialog .rt-path-list li');
  assert.equal(await browser.run('document.querySelectorAll("dialog .rt-path-list > li").length'), 1);
  assert.deepEqual(templates.paths, [path(nodes[1])]);
  assert.equal(await browser.run(`localStorage.getItem('${key}')`), original);

  other = true;
  await browser.visit('/routes?open=paths', '#path-name');
  assert.equal(await browser.run('document.querySelector("dialog:modal").innerText.includes("同名隧道")'), false);
  assert.equal(await browser.run(field('#path-name') + '.value'), '');
});

test('editing a rejected port replaces the stale server error with live validation', async t => {
  const { api, creates } = fixture();
  const browser = await chrome(t, api, 'en');
  const { visit, wait, run, send, width } = browser;
  const { choose, closed, enter, present, press } = controls(browser);
  await send('Page.enable');
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `(() => {
    const original = window.fetch;
    let reject = true;
    window.fetch = async (...args) => {
      const request = new Request(...args);
      if (reject && request.method === 'POST' && new URL(request.url).pathname.endsWith('/routes')) {
        reject = false;
        return Response.json({ code: 'VALIDATION_FAILED', message: 'Port conflict',
          request_id:'r4',details: { field: 'listen_port_start' } }, { status: 400 });
      }
      return original(request);
    };
  })()` });
  await width(1280, 900);
  await visit('/routes', '.rt-plus');
  await press('.rt-plus');
  await choose('#wiz-entry', entry.id);
  await choose('#wiz-port-mode', 'custom');
  await enter('#wiz-port-start', '21000');
  await enter(host, 'origin.example.com');
  await enter(port, '443');
  await press(primary);
  await present('#wiz-port-start[aria-invalid=true]');
  await wait('document.activeElement.id === "wiz-port-start"');
  const originalError = await run(field('#wiz-port-start-error') + '.innerText');
  await enter('#wiz-port-start', '0');
  await wait(field('#wiz-port-start-error') + '?.innerText !== ' + JSON.stringify(originalError));
  await present('#wiz-port-start[aria-invalid=true]');
  await enter('#wiz-port-start', '21001');
  await wait('!document.querySelector("#wiz-port-start-error, #wiz-port-start[aria-invalid=true], .rt-modal [role=alert]")');
  await press(primary);
  await closed();
  assert.equal(creates.length, 1);
  assert.equal(creates[0].listen_port_start, 21001);
});

test('direct TCP checks the SNI deny list and previews directional overrides without changing the rule default', async t => {
  const { api, creates } = fixture();
  const browser = await chrome(t, api, 'en');
  const { click, visit, wait, width } = browser;
  const { choose, closed, enter, present, press } = controls(browser);
  await width(1280, 900);
  await visit('/routes', '.rt-plus');
  await press('.rt-plus');
  await choose('#wiz-entry', entry.id);
  await controls(browser).expand('.rt-extras');
  await enter(host, 'origin.example.com');
  await enter(port, '443');
  await controls(browser).expand('.rt-speed');
  await choose('#rate-speed', '100000000');
  await click('.rt-advanced > summary');
  await wait("document.querySelector('.rt-advanced[open]')?.getAnimations({ subtree: true }).length === 0");
  await click('.rt-advanced details:has(#guard-sni-deny) > summary');
  await present('.rt-advanced details[open] #guard-sni-deny');
  await enter('#guard-sni-deny', '*.example.com');
  await press(primary);
  await present('#guard-sni-deny-error');
  assert.equal(creates.length, 0);
  await enter('#guard-sni-deny', 'other.example.com');
  await click('.rt-advanced details:has(#bw-up) > summary');
  await enter('#bw-up', '2000000');
  await enter('#bw-down', '0');
  await enter('#override-max-conns', 'ten');
  await enter('#override-max-src', '2147483648');
  await press(primary);
  await wait('document.activeElement.id === "override-max-conns"');
  await present('#override-max-src-error');
  assert.equal(creates.length, 0);
  await enter('#override-max-conns', '0');
  await enter('#override-max-src', '2147483647');
  await wait("document.querySelector('.rt-review').innerText.includes('↑ 2 Mbps · ↓ Unlimited')");
  await press(primary);
  await closed();
  assert.equal(creates.length, 1);
  assert.equal(creates[0].matcher_type, 'port');
  assert.equal(creates[0].matcher_value, '');
  assert.deepEqual(creates[0].guard.sni_blacklist, ['other.example.com']);
  assert.equal(creates[0].rate_limit.default_rate_bps, 100_000_000);
  assert.equal(creates[0].bandwidth_up_bps, 2_000_000);
  assert.equal(creates[0].bandwidth_down_bps, 0);
  assert.equal(creates[0].max_concurrent_conns_override, 0);
  assert.equal(creates[0].max_concurrent_per_ip_override, 2147483647);
});

test('create shortcut opens once with entry and destination together, then returns the address', async t => {
  const { api, routes } = fixture();
  const browser = await chrome(t, api, 'zh');
  const { run, visit, width, wait, shot } = browser;
  const { choose, press, paste, closed, checkPanel, present } = controls(browser);
  await width(1280, 860);
  await visit('/routes?create=1', 'body');
  await present('#wiz-entry');
  await wait('!location.search');
  await checkPanel('direct');
  await choose('#wiz-entry', entry.id);
  await paste(host, 'docs.example.com:443');
  assert.equal(await run('document.querySelector("#wiz-port-mode").value'), 'auto');
  assert.equal(await run('document.querySelector("#wiz-protocol").value'), 'tcp');
  assert.equal(await run('document.querySelector("#wiz-direction").checkVisibility()'), false);
  await width(360, 740);
  await checkPanel('direct-mobile');
  await press(primary);
  await closed();
  assert.equal(routes.length, 1);
  assert.equal(routes[0].targets[0].host, 'docs.example.com');
  assert.equal(routes[0].pinned_ingress_node_id, entry.id);
  await present('.rt-saved .rt-endpoint button');
  await present('.rt-list .rt-name-button');
  await wait('document.getAnimations().every(a => !Number.isFinite(a.effect.getTiming().iterations) || a.playState !== "running")');
  await shot('direct-receipt');
  await width(1280, 860);
  await shot('direct-list');
});

test('online node opens a preselected rule, without carrying the choice into the next draft', async t => {
  const { api, routes } = fixture();
  const browser = await chrome(t, api, 'zh');
  const { visit, click, wait } = browser;
  const { closed, value, present, press } = controls(browser);
  const actions = '.net-actions[aria-label="' + entry.name + '"] button[popovertarget]';
  // Keep the full popover visible. Centering a clipped menu item in the
  // default headless viewport scrolls the menu between measure and click.
  await browser.width(1280, 900);
  await visit('/nodes', actions);
  await click(actions);
  await click('.net-menu:popover-open a[href$="/routes?create=1"]');
  await value('#wiz-entry', entry.id);
  await value('#wiz-ingress', ingress.id);
  await present('#target-0-host');
  await wait('!location.search');
  await press('dialog:modal > .rv-panel-foot button:not(.rv-primary)');
  await closed();
  await press('.rt-plus');
  await value('#wiz-entry', '');
  await value('#wiz-ingress', '');
  assert.equal(routes.length, 0);
});
