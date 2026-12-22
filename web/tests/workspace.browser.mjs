// Chrome production-bundle checks with synthetic, isolated panel responses.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accounts } from './accounts.fixture.mjs';
import { chrome } from './select.chrome.mjs';

const created = '2582bb36-4e71-41d3-9f64-e846d28eabdc';
const own = '931a7c16-0b07-48ba-9166-2393a8421b28';
const grant = '8f161c12-9bee-40ee-941a-065c06c0f925';
const group = '22222222-2222-4222-8222-222222222222';
const fixture = { created, own, grant, group };

function install({ created, own, grant, group }, member) {
  const fallback = window.fetch;
  const grants = [], routes = [];
  const policy = {
    id: grant, name: 'Starter', traffic_limit_bytes: 2048,
    max_rules: 5, max_ports: 3, allow_direct: true, allow_udp: true, allowed_ingress_group_ids: [],
    allowed_egress_group_ids: [], reset_cycle: 'none', cutoff_mode: 'hard_cut',
  };
  const rule = { workspace_id: own, id: 'd36e46c0-2088-41ee-a9ec-4bac9734d70b', remark: 'Active on page two',
    listen_port_start: 21000, listen_port_end: 21000, targets: [{ host: 'example.test', port: 443 }], hops: [], protocol: 'tcp',
    ingress_group_id: group, lifecycle_state: 'active', traffic_used_bytes: 0 };
  window.writes = [];
  window.reads = [];
  window.fetch = async (...args) => {
    const request = new Request(...args);
    const { pathname, searchParams } = new URL(request.url);
    const path = pathname.replace(/^\/test\/api\/v1/, '');
    const query = Object.fromEntries(searchParams);
    const ok = data => Response.json({ data });
    const page = (items, total = items.length) => ok({ items, total, page: Number(query.page ?? 1), per_page: Number(query.per_page ?? 20) });
    if (request.method === 'GET') window.reads.push({ path, ...query });
    if (member && path === '/auth/me') return ok({ role: 'user', scopes: [], auth_method: 'cookie-session',
      user_id: 'ad63c7c9-622f-4f10-bad7-7ba5ec7a8371', tenant_id: own });
    if (path === '/capabilities') return ok({ capabilities: ['routes.create'] });
    if (path === '/quota-policies') return page([policy]);
    if (path === '/node-groups') return page([{ id: group, name: 'Public entry', role: 'ingress',
      multiplier_bps: 10000, overhead_factor_bps: 10000, multiplier_mode: 'ingress_only' }]);
    if (path.endsWith('/members')) return ok([]);
    if (path === '/quota-grants' || path === '/routes') {
      const list = path === '/routes' ? routes : grants;
      if (request.method === 'POST') {
        const body = await request.json();
        window.writes.push({ path, workspace: body.workspace_id });
        const result = { ...rule, ...body, used_bytes: 0 };
        list.push(result);
        return ok(result);
      }
      if (member && path === '/routes') {
        if (query.q) return page([]);
        if (query.page === '2') return page([rule], 201);
        return page([{ ...rule, id: 'other', workspace_id: created, remark: 'Foreign rule' },
          { ...rule, id: 'paused', remark: 'Paused rule', lifecycle_state: 'suspended' }], 201);
      }
      return page(list.filter(row => row.workspace_id === query.workspace_id));
    }
    return fallback(...args);
  };
}
const fill = (selector, value) => `(() => {
  const element = document.querySelector(${JSON.stringify(selector)});
  element.value = ${JSON.stringify(value)};
  element.dispatchEvent(new Event("change", { bubbles: true }));
})()`;
const ready = 'document.querySelector("dialog:modal")';
const creation = async (browser, options = {}) => {
  const { load, wait, click, type } = browser;
  await load('/users', { mode: 'open', ...options });
  await wait('document.querySelector("main .account-list")');
  await click('main .rv-page-head .rv-primary');
  await wait('document.activeElement.type === "email"');
  await type('dialog input[type=email]', 'new@example.test');
  await type('dialog input[type=password]', 'Synthetic secret 123');
  await click('dialog button[type=submit]');
  await wait('document.querySelector("dialog [role=status]")');
};

test('a receipt scopes both grant and first-rule writes, then returns to the issuing operator', { timeout: 60_000 }, async t => {
  const browser = await accounts(t);
  const { click, wait, type, evaluate, press, resize } = browser;
  await resize(1360, 860);
  await browser.send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + install + ')(' + JSON.stringify(fixture) + ', false)' });
  await creation(browser);
  await wait('document.querySelector("[data-setup=grant]")');
  await click('[data-setup=grant]');
  await wait('document.querySelector("dialog:modal select")?.options.length === 2');
  assert.ok((await evaluate(ready + '.innerText')).includes(created));
  assert.equal(await evaluate('JSON.stringify([location.href, history.state, localStorage, sessionStorage]) .includes("' + created + '")'), false);
  await evaluate(fill('dialog:modal select', grant));
  await type('dialog:modal [inputmode=numeric]', '1024');
  await wait('!document.querySelector("dialog:modal button[type=submit]").disabled');
  await click('dialog:modal button[type=submit]');
  await wait('document.querySelector("dialog:modal .text-accent[role=status], dialog:modal [role=alert]")');
  assert.equal(await evaluate('document.querySelector("dialog:modal [role=alert]")?.textContent ?? null'), null);
  await press('Escape');
  await wait('!' + ready);
  // Import has no workspace selector. Keep it out of both entry points until
  // the operator returns to their own workspace.
  assert.equal(await evaluate(`!!document.querySelector('.rt-actions a[href$="/import"]')`), false);
  await browser.shortcut();
  await wait('document.querySelector(".rv-palette input:focus")');
  assert.equal(await evaluate(`!!document.querySelector('.rv-palette [data-value="nav:import"]')`), false);
  await press('Escape');
  await wait('!' + ready);
  await click('.rt-plus');
  await wait('document.querySelector("#wiz-ingress")?.options.length === 2');
  assert.equal(await evaluate('document.querySelector("#wiz-workspace").disabled'), true);
  assert.equal(await evaluate('document.querySelector("#wiz-workspace").value'), created);
  await evaluate(fill('#wiz-ingress', group));
  const primary = 'dialog:modal .rv-panel-foot .rv-primary';
  await wait('document.querySelector("#target-0-host")');
  await type('#target-0-host', 'target.example.com');
  await type('#target-0-port', '443');
  await click(primary);
  await wait('!document.querySelector("dialog:modal") && document.querySelector(".rt-saved")');
  assert.deepEqual(await evaluate('window.writes'), [{ path: '/quota-grants', workspace: created }, { path: '/routes', workspace: created }]);
  assert.ok((await evaluate('window.reads.filter(r => ["/routes", "/quota-grants"].includes(r.path))'))
    .every(read => read.workspace_id === created));
  await click('[data-return-workspace]');
  await wait('window.reads.some(r => r.path === "/routes" && r.workspace_id === "' + own + '")');
  assert.equal(await evaluate('!!document.querySelector("[data-account-workspace], .rt-saved, dialog:modal")'), false);
  await wait(`document.querySelector('.rt-actions a[href$="/import"]')`);
});

test('a rule shortcut is one-time, and system.admin alone cannot act across workspaces', { timeout: 60_000 }, async t => {
  const browser = await accounts(t);
  const { click, wait, evaluate, resize } = browser;
  await resize(360, 800);
  await creation(browser, { locale: 'en' });
  await wait('document.querySelector("[data-setup=rule]")');
  await click('[data-setup=rule]');
  await wait('document.querySelector("dialog:modal #wiz-workspace")');
  assert.equal(await evaluate('document.querySelector("#wiz-workspace").value'), created);
  assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true);
  await evaluate('location.reload()');
  await wait('document.querySelector("[data-return-workspace]") && document.querySelector("main [role=alert]")');
  assert.equal(await evaluate('!!document.querySelector(".rt-plus, [data-account-workspace], dialog:modal")'), false);
  await creation(browser, { role: 'admin', scopes: ['system.admin'] });
  assert.equal(await evaluate('!!document.querySelector("[data-setup]")'), false);
  await browser.load('/settings');
  await wait('document.querySelector(".account-channel input[role=switch]")');
  await click('.account-channel input[role=switch]');
  await wait('document.querySelector("#tg-prerequisite")');
  assert.match(await evaluate('document.querySelector("#tg-prerequisite").textContent'), /RELVO_ALERT_TG_BOT_TOKEN/);
  assert.equal(await evaluate('!!document.querySelector(".account-settings input[type=password]")'), false);
});

test('members can reuse their own page-two entry after a search returns nothing', { timeout: 45_000 }, async t => {
  const { send, navigate, wait, click, evaluate, resize } = await chrome(t);
  await send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + install + ')(' + JSON.stringify(fixture) + ', true)' });
  await resize(1200, 860);
  await navigate('/portal');
  await wait('document.querySelector(".pt-rule")');
  await evaluate('document.querySelector(".pt-search input").focus()');
  await send('Input.insertText', { text: 'nothing' });
  await click('.pt-search button[type=submit]');
  await wait('document.querySelector(".pt-rules .rv-empty")');
  await click('.rt-plus');
  await wait('document.querySelector("dialog:modal nav button:last-of-type")');
  assert.doesNotMatch(await evaluate(ready + '.innerText'), /Foreign rule|Paused rule/);
  await wait('[...document.querySelector("dialog:modal").getAnimations({subtree:true})].every(a => !Number.isFinite(a.effect.getTiming().iterations))');
  await click('dialog:modal nav button:last-of-type');
  await wait('document.querySelector("#wiz-ingress")?.options.length === 2');
  assert.match(await evaluate('document.querySelector("#wiz-ingress").options[1].textContent'), /Active on page two/);
  assert.equal(await evaluate('window.reads.some(r => /nodes|node-groups/.test(r.path))'), false);
  assert.equal(await evaluate('window.reads.some(r => r.path === "/routes" && r.workspace_id !== "' + own + '")'), false);
});
