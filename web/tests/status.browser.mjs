// Public status and announcement scheduling with synthetic local data.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';

for (const locale of ['zh', 'en']) {
  test('status narrows results and shows optional scheduling for new announcements in ' + locale, async t => {
    const rows = Array.from({ length: 6 }, (_, i) => ({
      name: 'Node ' + (i + 1), status: i === 2 ? 'offline' : 'online',
    }));
    const { wait, run, visit, click, width, shot, send } = await chrome(t, (path) => {
      if (path.endsWith('/auth/me')) return { data: { user_id: 'test', role: 'super_admin',
        auth_method: 'cookie-session', tenant_id: 'tenant', scopes: ['system.admin'] } };
      if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
      if (path.endsWith('/status-page')) return { data: {
        generated_at: new Date().toISOString(), nodes: rows,
        node_counts: { total: 6, online: 5, offline: 1, drain: 0, paused_quota: 0 },
        route_counts: { total: 6, active: 6, suspended: 0, quota_exceeded: 0, suspended_pro: 0, expired_suspended: 0 },
        sync_counts: { total: 42, synced: 40, pending: 2, failed: 0 },
      } };
      if (path.endsWith('/announcements')) return { data: { items: [], total: 0, page: 1, per_page: 50 } };
    }, locale);
    await width(locale === 'zh' ? 360 : 1280, 900);
    await visit('/status', '.status-node-list');
    await wait('document.querySelector(".status-public .rv-primary")');
    await shot('status-' + locale);
    assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'), true);
    await click('.status-filter button');
    await wait('document.querySelectorAll(".status-node-list li").length === 1');
    assert.match(await run('document.querySelector(".status-node-list").innerText'), /Node 3/);
    await click('.status-filter input');
    await send('Input.insertText', { text: 'Node 1' });
    await wait('document.querySelector(".status-note button")');
    await click('.status-note button');
    await wait('document.querySelectorAll(".status-node-list li").length === 6');
    await click('.status-public .rv-primary');
    await wait('document.getElementById("ann-title")');
    assert.equal(await run('document.getElementById("ann-publish").closest("details").open'), false);
    await click('dialog details summary');
    await wait('document.getElementById("ann-publish").closest("details").open');
  });
}
