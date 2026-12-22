// Public status and announcement scheduling with synthetic local data.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';

function statusFixture(path) {
  const rows = Array.from({ length: 6 }, (_, i) => ({
    name: 'Node ' + (i + 1), status: i === 2 ? 'offline' : 'online',
  }));
  if (path.endsWith('/auth/me')) return { data: { user_id: 'test', role: 'super_admin',
    auth_method: 'cookie-session', tenant_id: 'tenant', scopes: ['system.admin'] } };
  if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
  if (path.endsWith('/status-page')) return { data: {
    generated_at: new Date().toISOString(), nodes: rows,
    node_counts: { total: 6, online: 5, offline: 1, drain: 0, paused_quota: 0 },
    route_counts: { total: 6, active: 6, suspended: 0, quota_exceeded: 0, suspended_extension: 0, expired_suspended: 0 },
    sync_counts: { total: 42, synced: 40, pending: 2, failed: 0 },
  } };
}

for (const locale of ['zh', 'en']) {
  test('status narrows results and shows optional scheduling for new announcements in ' + locale, async t => {
    const { wait, run, visit, click, width, shot, send } = await chrome(t, (path) => {
      if (path.endsWith('/announcements')) return { data: { items: [], total: 0, page: 1, per_page: 50 } };
      return statusFixture(path);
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

for (const locale of ['zh', 'en']) {
  test('one write per announcement editor, with retry after failure in ' + locale, async t => {
    let row = null;
    let fail = true;
    const writes = [];
    const { wait, run, visit, click, width, send } = await chrome(t, (path, _, method, body, res) => {
      if (path.endsWith('/announcements') && method === 'GET') {
        return { data: { items: row ? [row] : [], total: row ? 1 : 0, page: 1, per_page: 50 } };
      }
      if (!/\/announcements(?:\/notice)?$/.test(path)) return statusFixture(path);
      writes.push(method);
      if (fail) {
        res.statusCode = 409;
        return { code: 'CONFLICT', message: 'Retry' };
      }
      row = method === 'DELETE' ? null : { id: 'notice', publish_at: new Date().toISOString(), ...JSON.parse(body) };
      res.statusCode = method === 'POST' ? 201 : 200;
      return { data: row };
    }, locale);
    await width(locale === 'zh' ? 390 : 1360, 860);
    await visit('/status', '.status-node-list');
    await click('.status-public .rv-primary');
    await wait('document.getElementById("ann-title")');
    for (const selector of ['#ann-title', '#ann-body']) {
      await click(selector);
      await send('Input.insertText', { text: 'Announcement' });
    }
    // Both native submissions happen before the mutation observer can re-render.
    const twice = () => run('(() => { const form = document.querySelector("dialog form"); form.requestSubmit(); form.requestSubmit(); })()');
    const closed = () => wait('!document.querySelector("dialog[open]")');
    await twice();
    await wait('document.querySelector("dialog fieldset [role=alert]") && !document.querySelector("dialog fieldset").disabled');
    assert.deepEqual(writes, ['POST']);
    assert.equal(await run('document.getElementById("ann-title").value'), 'Announcement');
    fail = false;
    await twice();
    await closed();
    assert.deepEqual(writes, ['POST', 'POST']);
    await click('.status-notices li button');
    await wait('document.getElementById("ann-title")');
    await twice();
    await closed();
    assert.deepEqual(writes, ['POST', 'POST', 'PUT']);
    await click('.status-notices li button');
    await click('dialog .rv-danger');
    await wait('document.querySelector("dialog footer [role=alert]")');
    await run('(() => { const remove = document.querySelector("dialog .rv-danger"); remove.click(); remove.click(); })()');
    await closed();
    assert.deepEqual(writes, ['POST', 'POST', 'PUT', 'DELETE']);
    assert.equal(row, null);
  });
}
