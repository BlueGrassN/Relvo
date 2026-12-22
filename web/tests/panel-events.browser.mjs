import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { chrome } from './panels-chrome.mjs';

test('full navigations release SSE, history restores one live stream and missed state, logout stays closed',
  { timeout: 60000 }, async t => {
    const me = { role: 'user', user_id: 'b44ff96c-12c8-41c6-8473-291ca80be4b2',
      tenant_id: 'db2eab48-7097-497a-9d80-71ea64b4957c', auth_method: 'cookie-session', scopes: [] };
    const active = new Set();
    let opened = 0;
    let signedIn = true;
    let revision = 'initial';
    const { visit, run, send, wait, click, width } = await chrome(t, async (path, _, method, body, res) => {
      if (path === '/api/v1/auth/logout' && method === 'POST') {
        signedIn = false;
        return { data: {} };
      }
      if (path === '/api/v1/capabilities') return { data: { capabilities: [] } };
      if (path === '/api/v1/stream/events') opened++;
      if (!signedIn) {
        res.statusCode = 401;
        return { code: 'UNAUTHORIZED', message: 'Expired' };
      }
      if (path === '/api/v1/auth/me') return { data: me };
      if (path === '/api/v1/auth/sessions') return { data: [{
        ...me, id: revision, created_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z',
      }] };
      if (path === '/api/v1/stream/events') {
        // Present fresh data only after the new subscription, never on focus alone.
        revision = 'session-' + opened;
        active.add(res);
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
        res.write(': connected\n\n');
        await new Promise(resolve => res.once('close', resolve));
        active.delete(res);
        return {};
      }
    });
    const check = async (expected, count) => {
      for (let i = 0; i < 150 && (opened !== expected || active.size !== count); ++i) await delay(20);
      assert.deepEqual({ opened, active: active.size }, { opened: expected, active: count });
    };
    await width(1360);
    await send('Page.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', { source:
      'window.restores = 0; addEventListener("pageshow", event => { if (event.persisted) window.restores++; });' });
    const account = '#account-sessions .account-id';
    await visit('/account/security?doc=1', account);
    await check(1, 1);
    // A background tab stays live, including events received before returning to it.
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
    try {
      await send('Target.activateTarget', { targetId });
      await wait('document.hidden');
      revision = 'background';
      [...active][0].write('event: resync.required\ndata: {}\n\n');
      await wait('document.querySelector("' + account + '")?.textContent === "background"');
    } finally {
      await send('Target.closeTarget', { targetId });
    }
    await wait('!document.hidden');
    await check(1, 1);
    // More full page loads than Chromium's HTTP/1.1 per-origin connection pool.
    for (let doc = 2; doc <= 8; doc++) {
      await run('location.assign("/console/account/security?doc=' + doc + '")');
      await wait('location.search === "?doc=' + doc + '" && document.querySelector("' + account + '")');
      await check(doc, 1);
    }
    for (const [step, doc, expected] of [['back', 7, 9], ['forward', 8, 10]]) {
      await run('history.' + step + '()');
      await wait('window.restores === 1 && location.search === "?doc=' + doc + '"');
      await check(expected, 1);
      await wait('document.querySelector("' + account + '")?.textContent === "session-' + expected + '"');
    }
    await click('.st-profile');
    await wait('document.querySelector("#studio-profile:popover-open")');
    await click('#studio-profile > button:last-child');
    await wait('document.querySelector("#login-password")');
    assert.equal(signedIn, false);
    await check(10, 0);
    await run('history.back()');
    await wait('window.restores === 2 && document.querySelector("#login-password")');
    await check(10, 0);
  });
