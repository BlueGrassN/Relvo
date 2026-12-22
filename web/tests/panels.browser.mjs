// From web, npm run build && CHROME_PATH=/path/to/chrome node --test tests/panels.browser.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { checkPanelField, chrome } from './panels-chrome.mjs';

const workspace = '11111111-1111-4111-8111-111111111111';
const group = {
  id: '22222222-2222-4222-8222-222222222222', name: 'Demo Group', role: 'ingress', billing_direction: 'both_sum',
  multiplier_mode: 'ingress_only', multiplier_bps: 0, overhead_factor_bps: 10000, allow_private_targets: false,
};
const node = {
  name: 'Demo Node', id: '33333333-3333-4333-8333-333333333333', status: 'online', origin: 'local', config_version: 1,
  billing_reset_day: 1, billing_timezone: 'UTC', node_billing_direction: 'nic_tx_only', over_limit_action: 'alert',
  listen_ips: [], public_addrs: [], tunnel_endpoint: { addr: 'test.example', port: 443 },
  reserved_ports: '', port_pool_spec: '', ed25519_pubkey: '',
};
const panel = 'document.querySelector("dialog.rv-panel:modal")';

test('centered native dialogs across admin pages', { timeout: 45000 }, async (t) => {
  const writes = [];
  const api = async (path, query, method, body) => {
    const page = (items) => ({ items, page: 1, per_page: Number(query.get('per_page') ?? 20), total: items.length });
    if (method === 'POST') {
      writes.push({ path, data: JSON.parse(body) });
      await delay(500);
      return { data: { id: node.id } };
    }
    if (path.endsWith('/auth/me')) return { data: { user_id: node.id, role: 'super_admin',
      auth_method: 'cookie-session', tenant_id: workspace, scopes: ['system.admin'] } };
    if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
    if (path.endsWith('/status-page')) return { data: { nodes: [], node_counts: {}, route_counts: {},
      sync_counts: {}, generated_at: new Date().toISOString() } };
    if (path.endsWith('/members')) return { data: [] };
    if (path.endsWith('/node-groups')) return { data: page([group]) };
    if (path.endsWith('/nodes')) return { data: page([node]) };
    if (path.endsWith('/quota-policies')) return { data: page([{
      id: group.id, name: 'Fixture plan', traffic_limit_bytes: 1000,
      max_rules: 1, max_ports: 1, allow_direct: true, allow_udp: true, reset_cycle: 'none', cutoff_mode: 'hard_cut',
      allowed_ingress_group_ids: [], allowed_egress_group_ids: [],
    }]) };
    if (/\/(announcements|quota-grants|routes)$/.test(path)) return { data: page([]) };
  };
  const browser = await chrome(t, api, 'zh');
  const { click, esc, run, send, shot, visit, wait, width } = browser;
  const closed = () => wait('!' + panel);
  const confirm = 'document.querySelector("dialog[role=alertdialog]:modal")';
  const settled = (element) => wait(element + '?.getAnimations().length === 0');
  const rect = () => run('(' + panel + ').getBoundingClientRect().toJSON()');
  const opened = async (selector, w) => {
    await click(selector);
    await wait(panel);
    await wait(panel + '.getAnimations().some(a => a.transitionProperty === "transform")');
    await settled(panel);
    const frame = await rect();
    const [width, height] = await run('[innerWidth, innerHeight]');
    assert.equal(frame.width, w);
    assert.ok(frame.width < width && frame.height < height);
    assert.ok(Math.abs(frame.left + frame.right - width) < 2, 'horizontally centered');
    assert.ok(Math.abs(frame.top + frame.bottom - height) < 2, 'vertically centered');
    assert.ok(await run(panel + '.contains(document.activeElement)'));
    assert.ok(await run(panel + '.querySelector(".rv-panel-body").scrollWidth <= ' + panel + '.clientWidth'));
  };
  const closing = async () => {
    await wait(panel + '?.hasAttribute("data-closing")');
    assert.ok(await run(panel + '.inert'));
    await wait(`((d) => d && getComputedStyle(d).opacity < 1 &&
      d.getBoundingClientRect().width < d.offsetWidth &&
      Math.abs(d.getBoundingClientRect().left + d.getBoundingClientRect().right - innerWidth) < 2)(${panel})`);
    await closed();
  };
  const mask = async () => {
    for (const type of ['mousePressed', 'mouseReleased']) {
      await send('Input.dispatchMouseEvent', { type, x: 30, y: 300, button: 'left', clickCount: 1 });
    }
  };
  const fill = async (selector, value) => run(`{
    const input = document.querySelector(${JSON.stringify(selector)});
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), "value").set.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event(input.tagName === "SELECT" ? "change" : "input", { bubbles: true }));
  }`);
  const create = '.net-tools .rv-primary';
  const save = 'dialog:modal > .rv-panel-foot .rv-primary';
  const cancel = 'dialog:modal .rv-panel-foot .rv-btn:first-child';
  await width(1440, 900);
  await visit('/nodes', '.net-actions');
  await opened(create, 640);
  await shot('node');
  await esc();
  await closing();
  assert.ok(await run('document.activeElement.matches(".net-tools .rv-primary")'), 'focus restored');
  await opened('.net-actions button:first-child', 640);
  assert.equal(await run('document.querySelector("#node-name").value'), node.name);
  assert.equal(await run('document.querySelector("#node-tunnel-addr").value'), node.tunnel_endpoint.addr);
  assert.equal(await run('document.querySelector("#node-tunnel-port").value'), String(node.tunnel_endpoint.port));
  await mask();
  await closing();
  await click('.net-actions [popovertarget]');
  await opened('.net-menu:popover-open button:has(.lucide-key-round)', 640);
  await esc();
  await closing();
  await opened(create, 640);
  await click(cancel);
  await closing();
  await click('.net-switch button:nth-child(2)');
  await wait('location.search.includes("groups")');
  await opened('.net-actions button:has(.lucide-users)', 640);
  await wait(panel + '.querySelector("input[type=search]")');
  await click(cancel);
  await closing();
  await opened(create, 640);
  await fill('#group-name', 'New test group');
  await click(save);
  await wait(panel + '?.ariaBusy === "true"');
  await esc();
  await esc();
  await mask();
  assert.ok(await run(panel + '.open && !' + panel + '.inert'));
  await closing();
  assert.equal(writes.length, 1);
  assert.equal(writes[0].data.name, 'New test group');

  await visit('/routes', '.rt-plus');
  await opened('.rt-plus', 816);
  await shot('route');
  await wait('document.querySelector("#wiz-ingress").options.length > 1');
  await fill('#wiz-ingress', group.id);
  await wait('document.querySelector("#target-0-host")');
  await fill('#target-0-host', 'target.example');
  await fill('#target-0-port', '443');
  await click(save);
  await settled(confirm);
  assert.ok(await run(confirm + '.contains(document.activeElement)'));
  assert.ok(await run(confirm + '.offsetWidth < ' + panel + '.offsetWidth'));
  await esc();
  await wait('!document.querySelector("dialog[role=alertdialog]:modal")');
  assert.equal(await run('document.querySelector("#target-0-host").value'), 'target.example');
  await click(save);
  await settled(confirm);
  await click('dialog[role=alertdialog] .rv-primary');
  await closing();
  assert.equal(writes.length, 2);
  assert.equal(writes[1].data.ingress_group_id, group.id);
  await opened('.rt-actions button:has(.lucide-layers)', 816);
  await click('dialog:modal > .rv-panel-head button');
  await closing();
  await click('.rt-quota-tools > summary');
  await opened('#rule-quotas [role=group] > button', 640);
  await wait(panel + '.querySelector("select:enabled")');
  await click(cancel);
  await closing();
  await opened('#rule-quotas [role=group] > button:last-of-type', 640);
  assert.deepEqual(await run('Array.from(document.querySelectorAll("dialog:modal select:has(option[value=hard_cut]) option"), o => o.value)'),
    ['hard_cut', 'graceful_drain']);
  assert.equal(await run('document.querySelectorAll("dialog:modal input[inputmode=numeric]").length'), 3);
  await fill('dialog:modal input', 'Policy draft');
  await esc();
  await closing();
  await opened('#rule-quotas [role=group] > button:last-of-type', 640);
  assert.equal(await run('document.querySelector("dialog:modal input").value'), 'Policy draft');
  await esc();
  await closing();
  await opened('.rt-policy button', 640);
  assert.equal(await run('document.querySelector("dialog:modal input").value'), 'Fixture plan');
  await esc();
  await closing();
  await width(360, 760);
  await opened('.rt-plus', 344);
  await shot('route-mobile');
  await esc();
  await closing();
  await visit('/nodes', '.net-actions');
  await opened(create, 344);
  await shot('node-mobile');
  await esc();
  await closing();
  await width(320, 720);
  await visit('/status', '.status-public button:has(.lucide-plus)');
  // The button moves as the status cards settle on a narrow screen.
  await wait('document.getAnimations().every(a => !Number.isFinite(a.effect.getTiming().iterations) || a.playState !== "running")');
  await opened('.status-public button:has(.lucide-plus)', 304);
  await click('dialog:modal details:has(#ann-expires) > summary');
  await wait('document.querySelector("#ann-expires").checkVisibility() && !document.querySelector("dialog:modal").getAnimations({ subtree: true }).length');
  await checkPanelField(browser, '#ann-expires');
  await click(cancel);
  await closing();
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  await click('.status-public button:has(.lucide-plus)');
  await wait(panel);
  assert.equal(await run('getComputedStyle(' + panel + ').transform'), 'none');
  assert.equal(await run('getComputedStyle(' + panel + ').transitionProperty'), 'opacity');
  assert.ok(await run(panel + '.getAnimations({ subtree: true }).every(a => a.transitionProperty === "opacity")'));
  await esc();
  await closed();
});
