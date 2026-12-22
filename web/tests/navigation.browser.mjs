// CHROME_PATH=/path/to/chrome node --test tests/navigation.browser.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accounts } from './accounts.fixture.mjs';

const menus = { coast: '.rv-menu', orbit: '.orbit-menu', flux: '.fx-menu' };
const screens = {
  nodes: '.rv-page-head .net-switch',
  users: '.account-list',
  diag: '.net-diag',
  status: '.status-counts',
  routes: '.rt-actions a[href$="/import"]',
  import: '.imp-page .rv-page-head a[href$="/routes"]',
  settings: '.account-page > .rv-page-head a[href$="/backup"]',
  backup: '.bk-page .rv-page-head a[href$="/settings"]',
  portal: '.pt-layout',
};

function install(skin) {
  localStorage.setItem('relvo.skin', skin);
  const native = window.fetch;
  window.fetch = (...args) => {
    if (!new URL(new Request(...args).url).pathname.endsWith('/status-page')) return native(...args);
    return Promise.resolve(Response.json({ data: {
      generated_at: new Date().toISOString(), nodes: [],
      node_counts: { total: 0, online: 0, offline: 0, drain: 0, paused_quota: 0 },
      route_counts: { total: 0, active: 0, suspended: 0, expired_suspended: 0, quota_exceeded: 0, suspended_extension: 0 },
      sync_counts: { total: 0, synced: 0, pending: 0, failed: 0 },
    } }));
  };
}

// Inspect the actual hit targets, including controls in an open mobile menu.
// A hidden desktop copy or a link inside the account menu cannot satisfy this.
function navigation() {
  const entries = [...document.querySelectorAll('[data-page]')].filter(el => el.checkVisibility());
  const primary = entries.find(el => el.dataset.page === 'nodes')?.closest('nav');
  return {
    current: entries.filter(el => el.getAttribute('aria-current') === 'page').map(el => el.dataset.page),
    peers: entries.filter(el => primary && el.closest('nav') === primary).map(el => {
      const box = el.getBoundingClientRect();
      const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
      return {
        id: el.dataset.page, label: el.getAttribute('aria-label') || el.innerText,
        reachable: el.contains(hit) && box.left >= -1 && box.right <= innerWidth + 1,
      };
    }),
    ids: entries.map(el => el.dataset.page),
  };
}

async function fixture(t, skin) {
  const browser = await accounts(t);
  const { send, wait, evaluate, click, press } = browser;
  await send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + install + ')(' + JSON.stringify(skin) + ')' });
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  const screen = async path => {
    await wait(`location.pathname === '/test/${path}' && document.querySelector('${screens[path]}')?.checkVisibility()`);
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true, path + ' overflows');
  };
  const menu = async (current, next, locale) => {
    const toggle = menus[skin];
    const narrow = toggle && await evaluate(`document.querySelector('${toggle}').checkVisibility()`);
    if (narrow) {
      await click(toggle);
      await wait(`document.querySelector('${toggle}[aria-expanded="true"]')`);
    }
    const { current: selected, peers, ids } = await evaluate('(' + navigation + ')()');
    assert.deepEqual(selected, [current], 'Selected primary navigation item');
    assert.ok(!ids.includes('import') && !ids.includes('backup'), 'Import and backup belong to their parent pages');
    if (locale) {
      const labels = locale === 'zh'
        ? { nodes: /节点/, users: /用户/, diag: /诊断/, status: /公告|状态/ }
        : { nodes: /node/i, users: /user/i, diag: /diag/i, status: /status|announcement/i };
      for (const [id, pattern] of Object.entries(labels)) {
        const item = peers.find(row => row.id === id);
        assert.ok(item?.reachable, id + ' must be directly accessible alongside nodes in ' + locale);
        assert.match(item.label, pattern);
      }
    }
    if (next) {
      const scope = narrow && skin === 'coast' ? '.c-drawer ' : '';
      await click(scope + '[data-page="' + next + '"]');
    } else if (narrow) {
      await press('Escape');
    }
    if (narrow) await wait(`document.querySelector('${toggle}[aria-expanded="false"]')`);
    return ids;
  };
  const childPage = async (parent, child, active) => {
    await screen(parent);
    await click(screens[parent]);
    await screen(child);
    await menu(active);
    await click(screens[child]);
    await screen(parent);
  };
  return { ...browser, menu, screen, childPage };
}

for (const skin of ['studio', 'coast', 'orbit', 'grid', 'flux']) {
  test(skin + ' primary navigation, nested pages and permissions', { timeout: 120_000 }, async t => {
    const { load, resize, menu, screen, childPage, shortcut, wait, evaluate } = await fixture(t, skin);
    for (const [locale, phone] of [['zh', 390], ['en', 320]]) {
      await resize(1440, 950);
      await load('/nodes', { locale });
      assert.equal(await evaluate('document.documentElement.dataset.relvoSkin'), skin);
      for (const width of [1440, phone]) {
        await resize(width, width === 1440 ? 950 : 844);
        await screen('nodes');
        await menu('nodes', 'users', locale);
        await screen('users');
        await menu('users', 'diag');
        await screen('diag');
        await menu('diag', 'status');
        await screen('status');
        await menu('status', 'rules');
        await childPage('routes', 'import', 'rules');
        await menu('rules', 'settings');
        await childPage('settings', 'backup', 'settings');
        await menu('settings', 'nodes');
      }
    }

    // A delegated administrator has account and backup rights, without
    // access to the operator's inventory, rule imports or diagnostics.
    await load('/import', { role: 'user', scopes: ['system.admin'] });
    await screen('users');
    const delegated = await menu('users', 'settings');
    assert.ok(!delegated.some(id => ['nodes', 'rules', 'diag'].includes(id)));
    await childPage('settings', 'backup', 'settings');

    await resize(1440, 950);
    await load('/backup', { role: 'user', scopes: [], locale: 'en' });
    await screen('portal');
    const member = await menu('rules');
    assert.ok(!member.some(id => ['nodes', 'users', 'diag'].includes(id)));
    assert.ok(member.includes('status'));
    await shortcut();
    await wait('document.querySelector(".rv-palette input:focus")');
    const commands = await evaluate('Array.from(document.querySelectorAll(".rv-palette [data-value]"), el => el.dataset.value)');
    assert.ok(!commands.some(id => /^nav:(nodes|users|diag|routes|import|settings|backup)$/.test(id)));
    assert.equal(await evaluate('calls.some(c => /invites|security-settings/.test(c.path))'), false);
  });
}

test('anonymous status remains independent of the signed-in navigation', async t => {
  const { resize, load, screen, evaluate } = await fixture(t, 'studio');
  await resize(320, 844);
  await load('/status', { role: 'anonymous', scopes: [] });
  await screen('status');
  assert.ok(await evaluate('!!document.querySelector(".status-bar a[href$=login]") && !document.querySelector(".rv-shell")'));
});

test('the diagnostic empty state only offers rules to operators', async t => {
  const { resize, load, screen, click, wait, evaluate } = await fixture(t, 'coast');
  await resize(1440, 950);
  for (const role of ['user', 'super_admin']) {
    await load('/diag', { role, scopes: ['diag:run', 'speedtest:run'], capabilities: role === 'super_admin' ? ['speedtest.run'] : [] });
    await screen('diag');
    if (role === 'user') {
      assert.equal(await evaluate('!!document.querySelector(".net-diag .lucide-gauge")'), false);
      continue;
    }
    await wait('document.querySelector(".net-diag .lucide-gauge")');
    await click('.net-diag .net-switch button:nth-child(2)');
    await wait('document.querySelector("#diag-no-path")');
    assert.equal(await evaluate('!!document.querySelector(\'#diag-no-path a[href$="/routes"]\')'), role === 'super_admin');
  }
});

test('personal dashboard status and diagnostics keep the personal view', async t => {
  const { resize, load, screen, click, wait, evaluate } = await fixture(t, 'coast');
  await resize(1440, 950);
  await load('/portal');
  await screen('portal');
  await click('.c-links a[href$="/dashboard"]');
  await wait('document.querySelector(\'.ov-action[href$="/status"]\')');
  await click('.ov-action[href$="/status"]');
  await screen('status');
  const personal = `!document.querySelector('[data-page="nodes"], [data-page="users"]')`;
  assert.ok(await evaluate(personal));
  await click('[data-page="diag"]');
  await screen('diag');
  assert.ok(await evaluate(personal));
});
