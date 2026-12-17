// npm run build && CHROME_PATH=/path/to/chrome node --test tests/import.browser.mjs
// The browser serves the actual bundle with loopback-only synthetic API responses.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';
import { fixture, ingress } from './forwarding.fixture.mjs';

function preview({ context, format }, protocol) {
  const external_ref = format + ':' + protocol + ':18080:' + context.ingress_group_id + ':';
  const remark = format === 'aurora' ? 'Aurora 18080' : 'web';
  const item = {
    external_ref, metadata: { source_format: format, source_index: 0 },
    workspace_id: context.workspace_id, ingress_group_id: context.ingress_group_id,
    protocol, remark, matcher_type: 'port', matcher_value: '18080', direction: 'forward',
    port_map_mode: 'one_to_one', listen_port_start: 18080, listen_port_end: 18080, hops: [],
    targets: [{ host: '1.1.1.1', port: 443, allow_private_lan: false }],
  };
  const accepted = { index: 0, ok: true, external_ref, warnings: [] };
  return { data: {
    format, items: [item],
    rows: [{ ...accepted, protocol, remark, listen: '18080', targets: ['1.1.1.1:443'] }],
    report: { format, total: 1, accepted: 1, rejected: 0, items: [accepted],
      warnings: [{ code: 'direct_template', field: 'format', message: 'private-server-message' }] },
  } };
}

for (const [locale, width] of [['en', 1280], ['zh', 360]]) {
  test('structured downloads, local checks and confirmed submission in ' + locale, { timeout: 45_000 }, async t => {
    const { api, batches } = fixture();
    const previews = [];
    let badProtocol = false;
    const browser = await chrome(t, (path, query, method, body) => {
      if (path.endsWith('/import/preview') && method === 'POST') {
        const request = JSON.parse(body);
        previews.push(request);
        return preview(request, request.format === 'aurora' && !badProtocol ? 'tcp_udp' : request.context.default_protocol);
      }
      return api(path, query, method, body);
    }, locale);
    const { run, wait, click, visit, shot } = browser;
    const get = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';
    const choose = async (selector, value) => {
      await wait(get(selector + ' option[value="' + value + '"]'));
      await run(`(element => {
        element.value = ${JSON.stringify(value)};
        element.dispatchEvent(new Event('change', {bubbles:true}));
      })(${get(selector)})`);
      await wait(get(selector) + '.value === ' + JSON.stringify(value));
    };
    async function load(text, name) {
      await run(`(() => {
        const transfer = new DataTransfer();
        transfer.items.add(new File([${JSON.stringify(text)}], ${JSON.stringify(name)}));
        const input = document.querySelector('.imp-page input[type=file]');
        input.files = transfer.files;
        input.dispatchEvent(new Event('change', {bubbles:true}));
      })()`);
      await click('.imp-run .rv-primary');
    }
    await browser.width(width, 900);
    await visit('/import', '.imp-page select');
    assert.equal(await run(get('.imp-mode') + '.offsetWidth'), 0);
    await shot('import-start-' + locale);
    await run('(() => { const input = document.querySelector(".imp-page input[type=file]");'
      + 'const dt = new DataTransfer(); dt.items.add(new File(["test"], "rules.CSV"));'
      + 'input.files = dt.files; input.dispatchEvent(new Event("change", {bubbles:true})); })()');
    await wait(get('.imp-page select') + '.value === "generic_csv"');
    assert.equal(previews.length, 0);
    await choose('#imp-group', ingress.id);
    await choose('#imp-protocol', 'udp');
    const confirm = '.imp-mode input[type=checkbox]';
    const commit = '.imp-mode > .rv-primary';
    for (const [format, name] of [['flux','flvx.json'], ['nyanpass','nyanpass.jsonl'], ['aurora','aurora.json']]) {
      await choose('.imp-page select', format);
      const anchor = get('a[download="' + name + '"]');
      await wait(anchor);
      const text = await run('decodeURIComponent(' + anchor + '.href.split(",")[1])');
      const source = '\uFEFF' + text.replaceAll('\n', '\r\n');
      const count = previews.length;
      assert.equal(await run('!!' + get('#imp-protocol')), format !== 'aurora');
      if (format === 'aurora') {
        await click('.imp-page summary');
        await wait('document.querySelector(".imp-page pre")?.innerText.includes("forwardRule")');
        badProtocol = true;
        await load(source, name);
        await wait(get('.imp-run [role=alert]'));
        assert.ok(await run(get(commit) + '.disabled'));
        badProtocol = false;
      } else {
        await load('{"nodes":[{"secret":"private-export"}]}', name);
        await wait(get('.imp-run [role=alert]'));
        assert.equal(previews.length, count);
        assert.ok(await run(get(commit) + '.disabled'));
      }
      await load(source, name);
      await wait(get(confirm));
      assert.equal(await run('!!document.querySelector(".imp-preview input[type=checkbox]")'), false);
      assert.equal(await run('document.querySelector(".imp-preview table").scrollWidth <= document.querySelector(".imp-preview").clientWidth'), true);
      const request = previews.at(-1);
      assert.equal(request.format, format);
      assert.equal(request.content, source);
      assert.equal(request.context.ingress_group_id, ingress.id);
      assert.ok(await run(get(commit) + '.disabled'));
      assert.equal(batches.length, ['flux','nyanpass','aurora'].indexOf(format));
      const copy = await run(get('.imp-mode .imp-warning') + '.innerText');
      assert.ok(copy.includes(format === 'aurora' ? 'TCP+UDP' : 'UDP'));
      assert.doesNotMatch(await run('document.body.innerText'), /private-export|private-server-message/);
      assert.ok(await run('document.documentElement.scrollWidth <= innerWidth'), 'fits at ' + width);
      await shot('import-' + locale + '-' + format);
      await click(confirm);
      await wait('!' + get(commit) + '.disabled');
      await click(commit);
      await wait(get('.imp-page article li') + ' && ' + get(commit) + '.getAttribute("aria-busy") === "false"');
      assert.equal(batches.at(-1).items[0].protocol, format === 'aurora' ? 'tcp_udp' : 'udp');
      assert.ok(await run(get(commit) + '.disabled'));
    }
    assert.equal(batches.length, 3);
  });
}
