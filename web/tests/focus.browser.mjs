// npm run build && CHROME_PATH=/path/to/chrome node --test tests/focus.browser.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { chrome } from './panels-chrome.mjs';
import { fixture, entry, ingress, relay, exit } from './forwarding.fixture.mjs';

const saved = {
  name: 'Example tunnel', group: ingress.id, pin: entry.id,
  legs: [relay, exit].map(node => ({
    nodeId: node.id, endpoint: node.tunnel_endpoint.addr + ':' + node.tunnel_endpoint.port, automatic: true, transport: 'tls',
  })),
};
const advanceClock = 'Date.now = ((clock) => () => clock() + 65000)(Date.now);';
const focus = "window.dispatchEvent(new Event('visibilitychange'))";
const selected = "document.querySelector('.rt-path-picker select')";
const available = "document.querySelectorAll('.rt-reuse').length === 1";
const ready = available + " && " + selected + "?.value === 'saved/Example tunnel' && !" +
  selected + ".selectedOptions[0].disabled && !document.querySelector('.rt-step [role=alert]')";

function seeded() {
  const { api, routes, changeTemplates } = fixture();
  changeTemplates([saved]);
  const { data: me } = api('/auth/me', new URLSearchParams(), 'GET');
  routes.push({
    id: '5d4e5555-5555-4444-8444-555555555555', workspace_id: me.tenant_id,
    lifecycle_state: 'active', protocol: 'tcp', direction: 'forward', matcher_type: 'port',
    remark: 'Test rule', tags: [], listen_port_start: 20900, listen_port_end: 20900,
    ingress_group_id: ingress.id, pinned_ingress_node_id: entry.id, traffic_used_bytes: 0,
    hops: [relay, exit].map((node, i) => ({
      node_id: node.id, hop_index: i, endpoint: node.tunnel_endpoint.addr + ':' + node.tunnel_endpoint.port, scheme: 'tls',
      origin: 'local', server_name: node.id.replaceAll('-', '') + '.node.relvo.internal',
    })),
    targets: [{ host: 'app.example.com', port: 443, weight: 1 }],
  });
  return { api, me };
}

for (const refreshAccount of [false, true]) {
  test('focus restores a selected managed path and rule reuse' + (refreshAccount ? ' after an account refresh' : ''),
    { timeout: 30_000 }, async t => {
      const { api } = seeded();
      let focused = false;
      let authReads = 0;
      let groups = 0;
      let members = 0;
      const { run, wait, visit, click } = await chrome(t, async (...args) => {
        const path = args[0];
        if (focused) {
          if (path.endsWith('/auth/me')) { await delay(1200); authReads++; }
          if (path.endsWith('/node-groups')) { await delay(refreshAccount ? 15 : 80); groups++; }
          if (path.endsWith('/members')) { await delay(refreshAccount ? 50 : 350); members++; }
        }
        return api(...args);
      });
      await visit('/routes', '.rt-reuse');
      await click('.rt-plus');
      await wait(selected + "?.querySelector('option[value=\"saved/Example tunnel\"]:enabled')");
      await run(selected + ".value = 'saved/Example tunnel'; " + selected + ".dispatchEvent(new Event('change', { bubbles: true }))");
      await wait(ready);
      focused = true;
      if (refreshAccount) await run(advanceClock);
      for (let round = 1; round <= 2; round++) {
        await run(focus);
        // Verify membership after all three requests finish, including a delayed session refresh.
        // Keep the exact counts below so duplicate directory or account reads still fail.
        for (let i = 0; i < 200; i++) {
          if (groups >= round && authReads >= Number(refreshAccount) && members >= round * 3) break;
          await delay(25);
        }
        assert.equal(groups, round);
        assert.equal(authReads, Number(refreshAccount));
        assert.ok(members >= round * 3);
        await wait(ready);
      }
      await wait("document.querySelector('#target-0-host')?.checkVisibility()");
      assert.match(await run("document.querySelector('.rt-review').textContent"), new RegExp(exit.name));
    });
}

test('a returning operator needs fresh membership despite identical group IDs', { timeout: 20_000 }, async t => {
  const { api, me } = seeded();
  const other = 'e31088cd-5bb1-4760-8775-8dc11bd79b1b';
  let actor = me.user_id;
  let allowed = true;
  let reads = 0;
  const { run, visit, wait } = await chrome(t, async (...args) => {
    const path = args[0];
    if (path.endsWith('/auth/me')) {
      // Let the directory read finish under the prior identity first.
      await delay(220);
      return { data: { ...me, user_id: actor } };
    }
    if (path.endsWith('/members')) {
      reads++;
      if (!allowed) return { data: [] };
    }
    return api(...args);
  });
  await visit('/routes', '.rt-reuse');
  const initial = reads;
  actor = other;
  allowed = false;
  await run(advanceClock + focus);
  await delay(750);
  assert.equal(await run(available), false);
  assert.ok(reads >= initial + 3, 'the second operator requested their own memberships');
  actor = me.user_id;
  allowed = true;
  const denied = reads;
  await run(advanceClock + focus);
  await wait(available);
  assert.ok(reads >= denied + 3, 'the original operator was verified again');
});
