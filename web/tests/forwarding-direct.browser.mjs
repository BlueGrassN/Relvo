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

test('checking an edit shows server placement, leaves the rule untouched and expires on change', { timeout: 45_000 }, async t => {
  const { api, routes, updates, creates } = fixture();
  const id = 'c1111111-1111-4111-8111-111111111111';
  routes.push({
    id, workspace_id: 'a330d100-1d70-418f-96a0-000000000001', config_revision: 'rev-1',
    protocol: 'tcp', matcher_type: 'port', matcher_value: '23456', direction: 'forward', hops: [],
    inbound_proxy_protocol: 'off', outbound_proxy_protocol: 'off',
    ingress_group_id: ingress.id, listen_port_start: 23456, listen_port_end: 23456, lifecycle_state: 'active',
    targets: [{ host: 'first.example', port: 443, weight: 1 }], traffic_used_bytes: 0, remark: 'Original',
  });
  const checks = [];
  const { visit, click, wait, run, width, send } = await chrome(t, (path, query, method, body) => {
    if (path !== '/api/v1/routes/' + id + '/preview') return api(path, query, method, body);
    checks.push([method, JSON.parse(body)]);
    return { data: { hop_count: 0, max_hops: 3, affected_node_count: 1, affected_node_ids: [entry.id],
      listen_port_start: 23456, listen_port_end: 23456 } };
  });
  const edit = '.rt-row-actions button:has(.lucide-pencil)';
  await width(360, 780);
  await visit('/routes', edit);
  await click(edit);
  await wait('document.querySelector("dialog:modal [data-route-check]") && document.querySelector("dialog:modal").getAnimations().length === 0');
  await click('#wiz-remark');
  await run('document.activeElement.select()');
  await send('Input.insertText', { text: 'Edited' });
  await click('[data-route-check]');
  const status = 'document.querySelector("dialog:modal .rt-info [role=status]")';
  await wait(status + '?.innerText.includes("Rule check passed")');
  assert.deepEqual(checks, [['POST', { expected_config_revision: 'rev-1', remark: 'Edited' }]]);
  assert.match(await run(status + '.innerText'), /0 \/ 3[\s\S]*23456/);
  assert.ok(await run('document.querySelector(".rt-info details")?.textContent.includes("' + entry.id + '")'));
  assert.ok(await run('document.querySelector("dialog:modal").scrollWidth <= document.querySelector("dialog:modal").clientWidth'));
  assert.equal(await run('new Set(Array.from(document.querySelectorAll(".rt-rule-actions > button"), b => b.offsetTop)).size'), 1);
  await click('.rt-info details summary');
  await wait('document.querySelector(".rt-info details[open] ul")?.getBoundingClientRect().bottom <= document.querySelector(".rt-rule-actions").getBoundingClientRect().top');
  await click('#wiz-remark');
  await run('document.activeElement.select()');
  await send('Input.insertText', { text: 'Edited again' });
  // A failed render also removes the status. Verify the editor stays mounted,
  // checks its new draft and commits exactly what the second check reviewed.
  await wait('!' + status + ' && document.querySelector("#wiz-remark")?.value === "Edited again"');
  assert.equal(creates.length + updates.length, 0);
  assert.equal(routes[0].remark, 'Original');
  await click('[data-route-check]');
  await wait(status + '?.innerText.includes("Rule check passed")');
  assert.deepEqual(checks[1], ['POST', { expected_config_revision:'rev-1', remark:'Edited again' }]);
  await click('dialog:modal > .rv-panel-foot .rv-primary:enabled');
  await wait('!document.querySelector("dialog:modal") && document.querySelector(".rt-saved")');
  assert.deepEqual(updates, [checks[1][1]]);
  assert.equal(creates.length, 0);
});
