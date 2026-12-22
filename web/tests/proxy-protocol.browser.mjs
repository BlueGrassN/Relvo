import assert from 'node:assert/strict';
import { test } from 'node:test';
import { controls, field } from './forwarding-controls.mjs';
import { managedFixture } from './forwarding.fixture.mjs';
import { chrome } from './panels-chrome.mjs';

const inbound = '#adv-inbound-pp', outbound = '#adv-outbound-pp', trusted = '#adv-trusted-proxies';
const primary = 'dialog:modal > .rv-panel-foot .rv-primary:enabled';

for (const language of ['zh', 'en']) {
  test(language + ' validates trusted PROXY input, TCP versions and UDP tunnel headers', { timeout: 60_000 }, async t => {
    const { api, nodes, groups, creates, updates, changeTemplates } = managedFixture();
    changeTemplates([{
      name: 'TLS', group: groups[0].id, pin: nodes[0].id,
      legs: [{ nodeId: nodes[1].id, transport: 'tls', endpoint: '10.20.1.2:23001', automatic: true }],
    }]);
    const browser = await chrome(t, api, language);
    const { run, visit, wait, width } = browser;
    const { press, choose, enter, expand } = controls(browser);
    const value = selector => run(field(selector) + '.value');
    const menu = selector => run('[...' + field(selector) + '.options].filter(o => !o.disabled).map(o => o.value)');
    async function openOptions() {
      await expand('.rt-extras');
      await expand('.rt-advanced');
      await expand('.rt-advanced details:has(#adv-inbound-pp)');
    }
    await width(1280, 900);
    await visit('/routes', '.rt-plus');
    await press('.rt-plus');
    await choose('#wiz-entry', nodes[0].id);
    await enter('#target-0-host', '192.0.2.20');
    await enter('#target-0-port', '9443');
    await openOptions();
    assert.equal(await value(inbound), 'off');
    assert.equal(await value(outbound), 'off');
    assert.deepEqual(await menu(inbound), ['off', 'v1', 'v2', 'auto']);
    assert.deepEqual(await menu(outbound), ['off', 'v1', 'v2']);
    await choose(inbound, 'v1');
    await choose(outbound, 'v1');
    await press(primary);
    await wait(field(trusted + '-error'));
    assert.equal(creates.length, 0);
    await enter(trusted, '192.0.2.1/32');
    await press(primary);
    await wait('!document.querySelector("dialog:modal")');
    assert.equal(creates[0]?.inbound_proxy_protocol, 'v1');
    assert.equal(creates[0].outbound_proxy_protocol, 'v1');
    assert.deepEqual(creates[0].trusted_proxies, ['192.0.2.1/32']);

    const edit = '.rt-row-actions button:has(.lucide-pencil)';
    await visit('/routes', edit);
    await press(edit);
    await openOptions();
    assert.equal(await value(trusted), '192.0.2.1/32');
    for (const protocol of ['tcp_udp', 'udp']) {
      await choose('#wiz-protocol', protocol);
      assert.deepEqual(await menu(inbound), ['off', 'v2', 'auto']);
      assert.deepEqual(await menu(outbound), ['off', 'v2']);
      assert.equal(await value(inbound), 'v1');
      assert.equal(await value(outbound), 'v1');
      await press(primary);
      await wait(field(inbound + '-error'));
      await wait(field(outbound + '-error'));
      assert.equal(updates.length, 0);
    }
    await expand('.rt-tunnel');
    await choose('.rt-path-picker select', 'saved/TLS');
    await openOptions();
    await choose(inbound, 'auto');
    await choose(outbound, 'v2');
    assert.match(await run(field('.rt-advanced details:has(#adv-inbound-pp)') + '.innerText'),
      language === 'zh' ? /每个会话的首个数据报/ : /first datagram of each session/);
    await press(primary);
    await wait('!document.querySelector("dialog:modal")');
    assert.equal(updates.length, 1);
    assert.equal(updates[0].protocol, 'udp');
    assert.equal(updates[0].inbound_proxy_protocol, 'auto');
    assert.equal(updates[0].outbound_proxy_protocol, 'v2');
    assert.equal(updates[0].hops?.[0]?.scheme, 'tls');
    assert.ok(!Object.hasOwn(updates[0], 'trusted_proxies'));
  });
}
