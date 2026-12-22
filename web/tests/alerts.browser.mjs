import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accounts } from './accounts.fixture.mjs';

test('alert tests only submit a saved channel with CSRF and distinguish relay acceptance', async t => {
  const { load, evaluate, wait, click, type } = await accounts(t);
  const alerts = {
    alert_tg_enabled: true, alert_tg_chat_id: 'private-chat',
    alert_webhook_enabled: true, alert_webhook_url: 'https://example.invalid/destination',
    alert_smtp_enabled: true, alert_smtp_host: 'relay.example.invalid', alert_smtp_port: 587,
    alert_smtp_from: 'panel@example.invalid', alert_smtp_to: 'ops@example.invalid',
  };
  await load('/settings', { alerts });
  await wait('document.querySelectorAll("[data-alert-test] button").length === 3');
  for (const [channel, status] of [['telegram', '收件端'], ['webhook', '配置不完整'], ['smtp', '30 秒']]) {
    const root = '[data-alert-test=' + channel + ']';
    await click(root + ' button');
    await wait('document.querySelector("' + root + ' [role=status]")?.textContent.includes("' + status + '")');
    assert.ok(await evaluate('document.querySelector("' + root + ' button").disabled'));
    const request = await evaluate('calls.filter(c=>c.path==="/auth/alerts/test").at(-1)');
    assert.deepEqual(request, { method: 'POST', path: '/auth/alerts/test', fields: ['channel'], query: {}, csrf: 'fixture', channel });
  }
  assert.equal(await evaluate('document.body.innerText.includes("unlocalized fixture")'), false);
  await load('/settings', { alerts, locale: 'en' });
  await wait('document.querySelector("#acct-tg-chat")');
  await type('#acct-tg-chat', 'edited');
  await wait('document.querySelector("[data-alert-test]").innerText.includes("Save changes")');
  assert.equal(await evaluate('document.querySelectorAll("[data-alert-test] button:disabled").length'), 3);
  assert.equal(await evaluate('calls.some(c=>c.path==="/auth/alerts/test")'), false);
});
