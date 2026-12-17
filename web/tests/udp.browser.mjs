import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { managedFixture } from './forwarding.fixture.mjs';

for (const language of ['zh', 'en']) {
  test(language + ' preserves the direct protocol until the operator chooses UDP for a tunnel', { timeout: 30000 }, async t => {
    const { api, creates, nodes, groups, changeTemplates } = managedFixture();
    changeTemplates([{
      name: 'TLS', group: groups[0].id, pin: nodes[0].id,
      legs: [{ nodeId: nodes[1].id, transport: 'tls', endpoint: '10.20.1.2:23001', automatic: true }],
    }]);
    const { visit, wait, run, click, send } = await chrome(t, api, language);
    const field = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';
    const present = selector => wait(field(selector));
    async function choose(id, value) {
      const option = id + ' option[value=' + JSON.stringify(value) + ']';
      await present(option + ':enabled');
      await click(id);
      await present(id + ':open');
      await click(option);
      await wait(field(id) + '?.value === ' + JSON.stringify(value));
    }
    async function enter(id, text) {
      await click(id);
      await run('document.activeElement.select()');
      await send('Input.insertText', {text});
      await wait(field(id) + '?.value === ' + JSON.stringify(text));
    }

    const add = '.rt-actions .rt-plus';
    const submit = 'dialog:modal > .rv-panel-foot .rv-primary:enabled';
    await visit('/routes', add);
    await click(add);
    await present('#wiz-protocol');
    await wait("document.querySelector('dialog:modal').getAnimations().length === 0");
    await choose('#wiz-protocol', 'tcp_udp');
    await choose('.rt-path-picker select', 'saved/TLS');
    await present('#wiz-protocol option[value=tcp_udp]:disabled');
    await present('dialog:modal [role=alert]');
    const explanation = await run(field('dialog:modal [role=alert]') + '.innerText');
    assert.match(explanation, language === 'zh' ? /直连/ : /direct forwarding/);
    assert.equal(await run(field('#wiz-protocol') + '.value'), 'tcp_udp');
    await enter('#target-0-host', 'destination.example');
    await enter('#target-0-port', '5544');
    await click(submit);
    await present('dialog:modal [role=alert]');
    assert.equal(creates.length, 0);
    await choose('#wiz-protocol', 'udp');
    await click(submit);
    await wait('!document.querySelector("dialog:modal")');
    assert.equal(creates.length, 1);
    assert.equal(creates[0].protocol, 'udp');
    assert.equal(creates[0].hops[0].scheme, 'tls');
    assert.equal(creates[0].targets[0].host, 'destination.example');
  });
}
