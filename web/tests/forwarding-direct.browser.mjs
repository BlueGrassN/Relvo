import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { entry, fixture, ingress } from './forwarding.fixture.mjs';

test('single-destination operator keeps the original form and cannot truncate an existing destination list', { timeout: 60_000 }, async t => {
  const { api, routes, updates } = fixture();
  const { visit, click, wait, run, esc, width } = await chrome(t, api);
  await width(1300, 840);
  await visit('/routes', '.rt-plus');
  await click('.rt-plus');
  await wait(`document.querySelector('#wiz-entry option:enabled[value="${entry.id}"]')`);
  await run(`(() => {
    const select = document.querySelector('#wiz-entry');
    select.value = '${entry.id}';
    select.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await wait('document.querySelector("dialog:modal").getAnimations().length === 0');
  await click('dialog:modal .rv-panel-foot .rv-primary');
  await wait('document.querySelector("#target-0-host")');
  assert.equal(await run('!!document.querySelector("[data-add-fallback], #target-1-host")'), false);
  await esc();
  await wait('!document.querySelector("dialog:modal")');
  routes.push({
    id: 'c1111111-1111-4111-8111-111111111111', workspace_id: 'a330d100-1d70-418f-96a0-000000000001',
    protocol: 'tcp', matcher_type: 'port', matcher_value: '23456', direction: 'forward', hops: [],
    ingress_group_id: ingress.id, listen_port_start: 23456, listen_port_end: 23456, lifecycle_state: 'active',
    targets: ['first.example', 'backup.example'].map(host => ({ host, port: 443, weight: 1 })),
    traffic_used_bytes: 0, remark: 'Imported list',
  });
  const edit = '.rt-row-actions button:has(.lucide-pencil)';
  await visit('/routes', edit);
  await click(edit);
  await wait('document.querySelector("dialog:modal [role=alert]")');
  assert.match(await run('document.querySelector("dialog:modal").innerText'), /cannot preserve all destinations/);
  assert.equal(await run('!!document.querySelector("dialog:modal .rv-primary")'), false);
  assert.equal(updates.length, 0);
});
