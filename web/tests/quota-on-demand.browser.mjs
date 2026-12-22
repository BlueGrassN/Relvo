// npm run build && CHROME_PATH=/path/to/chrome node --test tests/quota-on-demand.browser.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { fixture, entry, exit, ingress } from './forwarding.fixture.mjs';

for (const language of ['zh', 'en']) {
  test('quota controls load on demand and respect read-only rows in ' + language, async t => {
    const { api, requests } = fixture();
    const { visit, click, run, wait } = await chrome(t, (path, query, method, body) => {
      const response = api(path, query, method, body);
      if (path.endsWith('/quota-grants')) {
        const allocation = { workspace_id: query.get('workspace_id'), policy_id: ingress.id,
          total_bytes: 1000, used_bytes: 250 };
        response.data.items = [{ ...allocation, id: entry.id, read_only: false },
          { ...allocation, id: exit.id, read_only: true },
          { ...allocation, id: ingress.id }];
        response.data.total = response.data.items.length;
      }
      return response;
    }, language);
    const toggle = '.rt-quota-tools > summary';
    await visit('/routes', toggle);
    await wait('document.querySelector(".rt-plus:enabled")');
    assert.equal(requests.filter(([path]) => path.includes('/quota-')).length, 0);
    await click(toggle);
    await wait('document.querySelectorAll("#rule-quotas .rt-balance").length === 3');
    const cards = await run('[...document.querySelectorAll("#rule-quotas .rt-balance")].map(el => [el.innerText, !!el.querySelector("button")])');
    assert.deepEqual(cards.map(([, canEdit]) => canEdit), [true, false, false]);
    for (const [text] of cards.slice(1)) {
      assert.match(text, language === 'zh' ? /仅供查看/ : /read-only/);
    }
    assert.ok(requests.some(([path]) => path.endsWith('/quota-policies')));
    await click(toggle);
    await wait('!document.querySelector("#rule-quotas")');
  });
}
