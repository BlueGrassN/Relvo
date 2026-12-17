// Run against either built bundle using the shared loopback Chrome fixture.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accounts } from './accounts.fixture.mjs';

const workspace = '2582bb36-4e71-41d3-9f64-e846d28eabdc';
const buttons = 'Array.from(document.querySelectorAll("dialog [data-setup]"), button => button.dataset.setup)';
const reads = 'calls.filter(c => ["/quota-grants", "/routes"].includes(c.path))';

test('each new workspace action requires its own scoped read', { timeout: 100_000 }, async t => {
  const { load, wait, click, type, evaluate, resize } = await accounts(t);
  await resize(390, 800);
  async function create(grant, rule, locale = 'en') {
    await load('/users', { mode: 'open', locale, access: { grant, rule } });
    await wait('document.querySelector("main .account-list")');
    await click('main .rv-page-head .rv-primary');
    await wait('document.activeElement.type === "email"');
    await type('dialog input[type=email]', 'new@example.test');
    await type('dialog input[type=password]', 'Synthetic secret 123');
    await click('dialog button[type=submit]');
    await wait('document.querySelector("dialog h3[role=status]") && ' + reads + '.length === 2');
    assert.match(await evaluate('document.querySelector("dialog h3").textContent'), /new@example.test/);
    const calls = await evaluate(reads);
    assert.deepEqual(calls.map(call => call.path).sort(), ['/quota-grants', '/routes']);
    for (const { method, query } of calls) {
      assert.equal(method, 'GET');
      assert.deepEqual(query, { workspace_id: workspace, per_page: '1' });
    }
  }
  for (const [grant, rule, visible] of [[403, 200, ['rule']], [200, 403, ['grant']], [403, 403, []]]) {
    await create([grant], [rule], visible.length ? 'en' : 'zh');
    await wait('document.querySelector("[data-access-denied]") && ' + buttons + '.length === ' + visible.length);
    assert.deepEqual(await evaluate(buttons), visible);
    const text = await evaluate('document.querySelector("dialog").innerText');
    assert.doesNotMatch(text, /private error/);
    assert.match(text, visible.length ? /cannot access/ : /无权访问/);
    assert.equal(await evaluate('!!document.querySelector("[data-retry-access]")'), false);
    await click('dialog .rv-panel-foot button');
    await wait('!document.querySelector("dialog")');
    assert.equal(await evaluate('location.pathname'), '/test/users');
  }

  await create([503, 200], ['hold']);
  await wait('document.querySelector("[data-retry-access]") && window.releaseRead');
  assert.deepEqual(await evaluate(buttons), []);
  await evaluate('window.releaseRead()');
  await wait('document.querySelector("[data-setup=rule]")');
  assert.deepEqual(await evaluate(buttons), ['rule']);
  await click('[data-retry-access]');
  await wait(buttons + '.length === 2');
  assert.deepEqual(await evaluate(buttons), ['grant', 'rule']);
  assert.equal(await evaluate(reads + '.length'), 3);
  assert.equal(await evaluate(reads + '.at(-1).path'), '/quota-grants');
  assert.equal(await evaluate('calls.filter(c => c.path === "/auth/register").length'), 1);

  await create(['wrong'], [200]);
  await wait('document.querySelector("[data-retry-access]") && document.querySelector("[data-setup=rule]")');
  assert.deepEqual(await evaluate(buttons), ['rule']);
  assert.doesNotMatch(await evaluate('document.body.innerText'), /unrelated data/);

  await create([200], [401]);
  await wait('document.querySelector("dialog [role=alert]")');
  assert.deepEqual(await evaluate(buttons), []);
  assert.match(await evaluate('document.querySelector("dialog").innerText'), /Sign in again/);
});
