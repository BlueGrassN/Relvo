// Run against either console build. The transport fixture records the two drafts sent by Chromium.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { controls, field } from './forwarding-controls.mjs';
import { chrome } from './panels-chrome.mjs';
import { entry, fixture } from './forwarding.fixture.mjs';

const primary = 'dialog:modal > .rv-panel-foot .rv-primary';

test('shared TCP listener validates SNI and saves two distinct exact names', { timeout: 90_000 }, async t => {
  const { api, creates } = fixture();
  const browser = await chrome(t, (...args) => {
    const response = api(...args);
    if (args[0].endsWith('/routes') && args[2] === 'POST') Object.assign(response.data, creates.at(-1));
    return response;
  }, 'en');
  const { run, visit, wait, width } = browser;
  const { press, expand, enter, choose } = controls(browser);
  await width(1280, 900);
  await visit('/routes', '.rt-plus');
  for (const site of ['Shop', 'Files']) {
    await press('.rt-plus');
    await choose('#wiz-entry', entry.id);
    await choose('#wiz-port-mode', 'custom');
    await enter('#wiz-port-start', '21001');
    await enter('#target-0-host', site.toLowerCase() + '.origin.example');
    await enter('#target-0-port', '443');
    await expand('.rt-extras');
    await expand('.rt-editor-options > details:has(#wiz-matcher-type)');
    await choose('#wiz-matcher-type', 'tls_sni');
    await wait(field('#wiz-direction option[value=reverse]:disabled'));
    if (site === 'Shop') {
      await enter('#wiz-matcher-value', '*.example.com');
      await press(primary);
      await wait(field('#wiz-matcher-value-error'));
    }
    await enter('#wiz-matcher-value', site + '.Example.com');
    if (site === 'Shop') {
      await expand('.rt-advanced');
      await expand('.rt-advanced details:has(#guard-sni-deny)');
      await enter('#guard-sni-deny', 'shop.example.com');
      await press(primary);
      await wait(field('#wiz-matcher-value-error') + "?.textContent.includes('deny list')");
      assert.equal(creates.length, 0);
      await enter('#guard-sni-deny', 'other.example.com');
    }
    await press(primary);
    await wait('!document.querySelector("dialog:modal")');
  }
  assert.deepEqual(creates.map(r => [r.matcher_type, r.matcher_value, r.listen_port_start, r.listen_port_end, r.targets[0].host]),
    [['tls_sni', 'shop.example.com', 21001, 21001, 'shop.origin.example'],
      ['tls_sni', 'files.example.com', 21001, 21001, 'files.origin.example']]);
  assert.deepEqual(creates[0].guard.sni_blacklist, ['other.example.com']);
  const edit = '.rt-row-actions button:has(.lucide-pencil)';
  await visit('/routes', edit);
  await press(edit);
  await wait(field('#wiz-matcher-type') + '?.value === "tls_sni"');
  assert.match(await run(field('#wiz-matcher-value') + '.value'), /^(shop|files)\.example\.com$/);
});
