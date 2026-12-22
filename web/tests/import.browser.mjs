// npm run build && CHROME_PATH=/path/to/chrome node --test tests/import.browser.mjs
// The browser serves the actual bundle with loopback-only synthetic API responses.
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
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
    const samples = [['flux','flvx.json'], ['nyanpass_legacy','nyanpass_legacy.json'],
      ['nyanpass','nyanpass.json'], ['nyanpass','nyanpass.jsonl'], ['aurora','aurora.json']];
    for (const [idx, [format, name]] of samples.entries()) {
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
      assert.equal(batches.length, idx);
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
    assert.equal(batches.length, samples.length);
  });
}

test('review and download all source rows and only the submitted batch, even under a conflict filter', { timeout: 45_000 }, async t => {
  const { api, batches } = fixture();
  const { click, run, send, visit, wait, width } = await chrome(t, (path, query, method, body) => {
    if (!path.endsWith('/import/preview')) return api(path, query, method, body);
    const request = JSON.parse(body);
    const { data } = preview(request, 'tcp');
    const duplicate = { index: 1, ok: false, targets: [], warnings: [], error: {
      code: 'CONFLICT', message: 'private-error', details: { reason_code: 'duplicate_item', conflict_index: '0' },
    } };
    const external_ref = 'private-ref';
    const second = { ...data.rows[0], index: 2, external_ref, listen: '18081',
      warnings: [{ code: 'placement_unchecked', field: 'ingress', message: 'private-message' }] };
    data.rows.push(duplicate, second);
    data.items.push({ ...data.items[0], external_ref, listen_port_start: 18081, listen_port_end: 18081,
      matcher_value: '18081', metadata: { source_format: request.format, source_index: 2 } });
    data.report = { format: request.format, total: 3, accepted: 2, rejected: 1, items: data.rows };
    return { data };
  });
  const dir = await mkdtemp(join(tmpdir(), 'relvo-import-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: dir });
  const readCsv = async name => {
    for (let i = 0; i < 80; i++) {
      const text = await readFile(join(dir, name), 'utf8').catch(() => '');
      if (text) {
        assert.doesNotMatch(text, /private-|1\.1\.1\.1/);
        return text.trim().split('\r\n');
      }
      await delay(50);
    }
    assert.fail('Missing CSV ' + name);
  };
  await width(360, 900);
  await visit('/import', '.imp-page select');
  await wait('document.querySelector("#imp-group option[value=\\"' + ingress.id + '\\"]")');
  await run(`(() => {
    const group = document.querySelector('#imp-group');
    group.value = ${JSON.stringify(ingress.id)};
    group.dispatchEvent(new Event('change', { bubbles: true }));
    const transfer = new DataTransfer();
    transfer.items.add(new File(['listen_port,target_host,target_port\\n18080,1.1.1.1,443\\n18080,1.1.1.1,443\\n18081,1.1.1.1,443'], 'rules.csv'));
    const input = document.querySelector('.imp-page input[type=file]');
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  await wait('document.querySelector(\'a[download="rules.csv"]\')');
  await click('.imp-run .rv-primary');
  await click('.imp-preview input[value=conflicts]');
  await wait('document.querySelectorAll(".imp-preview tbody tr").length === 1');
  await click('.imp-preview-download');
  const allRows = await readCsv('import-preview.csv');
  assert.equal(allRows.length, 4);
  assert.match(allRows[2], /"2","Conflict".*preview row 1/);
  assert.match(allRows[3], /have not been checked/);
  await click('.imp-mode > .rv-primary');
  await wait('document.querySelector("dialog:modal")?.innerText.includes("1 rejected")');
  assert.equal(batches.length, 0);
  await click('dialog:modal [data-initial-focus]');
  await wait('!document.querySelector("dialog:modal")');
  assert.equal(batches.length, 0);
  await click('.imp-mode > .rv-primary');
  await wait('document.querySelector("dialog:modal")?.innerText.includes("ingress checks")');
  await click('dialog:modal .rv-panel-foot .rv-primary');
  await click('.imp-receipt-download');
  assert.equal(batches.length, 1);
  assert.equal(batches[0].items.length, 2);
  const receipt = await readCsv('import-batch-1.csv');
  assert.equal(receipt.length, 3);
  assert.match(receipt[1], /"1","1","Succeeded"/);
  assert.match(receipt[2], /"2","3","Failed"/);
  assert.ok(await run('document.documentElement.scrollWidth <= innerWidth'));
});

test('large previews scroll through all 2048 records with bounded DOM rows', { timeout: 45000 }, async t => {
  const {api}=fixture();
  const {visit,wait,click,width,run}=await chrome(t,(path,query,method,text)=>{
    if (!path.endsWith('/import/preview')) return api(path,query,method,text);
    const request=JSON.parse(text);
    const {data}=preview(request,'tcp');
    const items=[], rows=[];
    for (let index=0; index<2048; index++) {
      const port=20000+index;
      const external_ref='ref-'+index;
      const remark='item-'+index;
      items.push({...data.items[0],external_ref,remark,listen_port_start:port,listen_port_end:port,
        matcher_value:String(port),metadata:{source_format:request.format,source_index:index}});
      rows.push({...data.rows[0],index,external_ref,remark,listen:String(port)});
    }
    return {data:{...data,items,rows,report:{format:request.format,total:rows.length,accepted:rows.length,rejected:0,items:rows}}};
  });
  await width(1366,900);
  await visit('/import','.imp-page select');
  await wait('document.querySelector("#imp-group option[value=\\"' + ingress.id + '\\"]")');
  await run('(()=>{const group=document.querySelector("#imp-group");group.value="'+ingress.id+'";group.dispatchEvent(new Event("change",{bubbles:true}));const input=document.querySelector(".imp-page input[type=file]");const d=new DataTransfer();d.items.add(new File(["listen_port,target_host,target_port\\n18080,1.1.1.1,443"],"rules.csv"));input.files=d.files;input.dispatchEvent(new Event("change",{bubbles:true}))})()');
  await wait('document.querySelector(\'a[download="rules.csv"]\')');
  await click('.imp-run .rv-primary');
  await wait('document.querySelector(".rv-window tr[aria-rowindex]")');
  await run('document.querySelector(".rv-window").scrollTop=64*1000');
  await wait('document.querySelector(".rv-window").innerText.includes("item-1000")');
  assert.equal(await run('document.querySelectorAll(".rv-window tr[aria-rowindex]").length'),20);
  await width(360,812);
  await run('document.querySelector(".rv-window").scrollTop=1e7');
  await wait('document.querySelector(".rv-window").innerText.includes("item-2047")');
  assert.ok(await run('document.documentElement.scrollWidth<=innerWidth'));
  assert.equal(await run('document.querySelectorAll(".rv-window tr[aria-rowindex]").length'),20);
});
