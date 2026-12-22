// Local production bundle with synthetic redacted config and a second editor.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';

const user = '11111111-1111-4111-8111-111111111111';
const select = value => 'document.querySelector(' + JSON.stringify(value) + ')';
for (const locale of ['zh', 'en']) {
  test('schedule reload keeps local edits and stops conflicting saves in ' + locale, { timeout: 35_000 }, async t => {
    const config = {
      scheduler: { interval_secs: 600, keep_last: 3, run_on_start: false },
      has_backup_passphrase: false,
      telegram: { enabled: false, configured: false },
      s3: { enabled: false, configured: false, path_style: false },
      webdav: { enabled: false, configured: false, allow_http: false },
    };
    const puts = [];
    let unavailable = false;
    const { wait, run, visit, click, width } = await chrome(t, (path, params, method, body) => {
      if (path.endsWith('/auth/me')) return { data: { user_id: user, role: 'super_admin',
        auth_method: 'cookie-session', tenant_id: user, scopes: ['system.admin'] } };
      if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
      if (!path.endsWith('/backup/config')) return;
      if (method === 'PUT') {
        const input = JSON.parse(body);
        puts.push(input);
        config.scheduler = input.scheduler;
        if (input.telegram) Object.assign(config.telegram, input.telegram);
      } else if (unavailable) return;
      return { data: config };
    }, locale);
    const fill = (id, value) => run('((el) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")'
      + '.set.call(el,' + JSON.stringify(value) + '); el.dispatchEvent(new Event("input",{bubbles:true})); })(' + select(id) + ')');
    const interval = select('#bk-interval');
    const keep = select('#bk-keep');
    const start = select('#bk-run-on-start');
    const ready = '!' + select('#bk-reload') + '.disabled';
    await width(locale === 'zh' ? 360 : 1220, 920);
    await visit('/backup', '#bk-export-password');
    assert.equal(await run('document.querySelector("#bk-task-export").getAttribute("aria-pressed")'), 'true');
    assert.equal(await run('document.querySelector("#bk-restore-file").offsetWidth'), 0);
    assert.equal(await run('!!document.querySelector("#bk-frequency")'), false);
    await click('#bk-task-schedule');
    await wait(select('#bk-task-schedule') + '.getAttribute("aria-pressed") === "true"');
    await wait(interval);
    assert.match(await run(select('#bk-passphrase-status') + '.innerText'), locale === 'zh' ? /尚未设置/ : /No scheduled/);
    config.scheduler = { interval_secs: 7200, keep_last: 8, run_on_start: true };
    config.has_backup_passphrase = true;
    config.last_run = { finished_at_unix: 1700000000, outcome: 'delivery_failed',
      pushed: ['telegram'], failed_sinks: ['s3', 'webdav'], url: 'private-endpoint', error: 'private-error' };
    await click('#bk-reload');
    await wait(interval + '.value === "7200" && ' + keep + '.value === "8" && ' + start + '.checked');
    assert.match(await run(select('#bk-passphrase-status') + '.innerText'), locale === 'zh' ? /已设置/ : /is saved/);
    const status = await run(select('#bk-last-run') + '.innerText');
    assert.match(status, locale === 'zh' ? /本地备份已保存/ : /Local backup saved/);
    assert.match(status, /S3 .*WebDAV/);
    assert.match(status, /Telegram/);
    assert.doesNotMatch(status, /private-/);
    config.last_run = { finished_at_unix: 1700000001, outcome: 'completed', pushed: ['s3'], failed_sinks: [] };
    await click('details:has(#bk-tg-chat) > summary');
    await fill('#bk-tg-chat', 'destination');
    config.scheduler.keep_last = 9;
    await click('#bk-save');
    await wait(ready + ' && ' + keep + '.value === "9"');
    assert.doesNotMatch(await run(select('#bk-last-run') + '.innerText'), /WebDAV|Telegram/);
    assert.deepEqual(puts, [{ scheduler: { interval_secs: 7200, keep_last: 9, run_on_start: true },
      telegram: { enabled: false, chat_id: 'destination' } }]);

    await run('((el) => { el.value = "3600"; el.dispatchEvent(new Event("change", { bubbles: true })); })(' + select('#bk-frequency') + ')');
    await wait('!' + interval);
    await click('#bk-task-export');
    await wait(select('#bk-task-export') + '.getAttribute("aria-pressed") === "true"');
    await click('#bk-task-schedule');
    await wait(select('#bk-task-schedule') + '.getAttribute("aria-pressed") === "true"');
    assert.equal(await run(select('#bk-frequency') + '.value'), '3600');
    config.scheduler = { ...config.scheduler, keep_last: 7, run_on_start: false };
    await click('#bk-reload');
    await wait(ready + ' && ' + keep + '.value === "7" && !' + start + '.checked');
    assert.equal(await run(select('#bk-frequency') + '.value'), '3600');
    await fill('#bk-keep', '15');
    config.scheduler.interval_secs = 1800;
    await click('#bk-save');
    await wait(select('#bk-conflicts') + '?.innerText.includes("1800")');
    assert.equal(await run(select('#bk-save') + '.disabled'), true);
    assert.equal(puts.length, 1);
    assert.equal(await run('document.documentElement.scrollWidth <= window.innerWidth'), true);
    await click('#bk-use-server');
    await wait(interval + '.value === "1800" && ' + keep + '.value === "15"');
    config.scheduler.keep_last = 13;
    await click('#bk-reload');
    await wait(select('#bk-conflicts') + '?.innerText.includes("13")');
    await click('#bk-use-local');
    await wait('!' + select('#bk-save') + '.disabled');
    assert.equal(puts.length, 1);
    await click('#bk-save');
    await wait(ready + ' && !' + select('#bk-conflicts'));
    assert.deepEqual(puts[1], { scheduler: { interval_secs: 1800, keep_last: 15, run_on_start: false } });

    unavailable = true;
    await fill('#bk-keep', '16');
    await click('#bk-save');
    await wait(ready + ' && ' + select('.bk-panel .bk-message[role=alert]'));
    assert.equal(puts.length, 2);
    assert.equal(await run(keep + '.value'), '16');
  });
}

test('restore puts the second passphrase beside confirmation and clears it on task change', async t => {
  const requests = [];
  const validation = { ca_verified: true, requires_offline_import: false, manifest: {
    format: 1, created_at_unix: 1_800_000_000, cluster_epoch: 'test',
    migrations: [], db_len: 8192, app_version: 'test',
  } };
  const { wait, run, visit, click, width, shot } = await chrome(t, (path, params, method) => {
    if (path.endsWith('/auth/me')) return { data: { user_id: user, role: 'super_admin',
      auth_method: 'cookie-session', tenant_id: user, scopes: ['system.admin'] } };
    if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
    if (method === 'POST') requests.push(path.split('/').at(-1));
    if (path.endsWith('/restore/validate')) return { data: validation };
    if (path.endsWith('/restore/stage')) return { data: { restart_required: true, validation } };
  }, 'zh');
  await width(360, 820);
  await visit('/backup?tab=restore', '#bk-restore-file');
  assert.equal(await run(select('#bk-task-restore') + '.getAttribute("aria-pressed")'), 'true');
  await click('#bk-task-export');
  await wait(select('#bk-task-export') + '.getAttribute("aria-pressed") === "true"');
  await shot('backup-manual');
  await click('#bk-task-restore');
  await wait(select('#bk-task-restore') + '.getAttribute("aria-pressed") === "true"');
  const pickFile = () => run('(() => { const f = document.getElementById("bk-restore-file");'
    + 'const dt = new DataTransfer(); dt.items.add(new File(["demo"], "demo.rvbk"));'
    + 'f.files = dt.files; f.dispatchEvent(new Event("change", {bubbles:true})); })()');
  const fill = () => run('((el) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")'
    + '.set.call(el, "synthetic-passphrase"); el.dispatchEvent(new Event("input", {bubbles:true})); })('
    + select('#bk-restore-password') + ')');
  const active = '.bk-panel:not([hidden])';
  await pickFile();
  await fill();
  await click(active + ' .rv-primary');
  await wait(select('#bk-checks'));
  assert.deepEqual(requests, ['validate']);
  assert.equal(await run(select('#bk-restore-password') + '.value'), '');
  assert.equal(await run(select(active + ' .rv-danger') + '.disabled'), true);
  await click(active + ' input[type=checkbox]');
  await fill();
  const returnToRestore = async () => {
    await click('#bk-task-export');
    await wait(select('#bk-task-export') + '.getAttribute("aria-pressed") === "true"');
    await click('#bk-task-restore');
    await wait(select('#bk-task-restore') + '.getAttribute("aria-pressed") === "true"');
    assert.equal(await run(select('#bk-restore-password') + '.value'), '');
    assert.equal(await run(select('#bk-restore-file') + '.files.length'), 0);
    assert.equal(await run(select('#bk-checks')), null);
    assert.equal(await run(select(active + ' .rv-danger')), null);
  };
  await returnToRestore();
  await fill();
  await click(active + ' .rv-primary');
  await wait(select(active + ' [role=alert]'));
  assert.deepEqual(requests, ['validate']);
  await pickFile();
  await fill();
  await click(active + ' .rv-primary');
  await wait(select('#bk-checks'));
  assert.equal(await run(select(active + ' .rv-danger') + '.disabled'), true);
  await click(active + ' input[type=checkbox]');
  await fill();
  assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'), true);
  await shot('backup-confirm');
  await click(active + ' .rv-danger');
  await wait(select(active + ' [role=status]'));
  assert.deepEqual(requests, ['validate', 'validate', 'stage']);
  await returnToRestore();
  assert.match(await run(select(active + ' [role=status]') + '.innerText'), /demo\.rvbk/);
  assert.equal(await run(select('#bk-restore-password') + '.value'), '');

  // An earlier staging receipt must never authorize an offline-only import.
  validation.requires_offline_import = true;
  await pickFile();
  await fill();
  await click(active + ' .rv-primary');
  await wait(select(active) + '.innerText.includes("离线恢复")');
  for (const field of ['.rv-danger', 'input[type=checkbox]', '#bk-restore-password']) {
    assert.equal(await run(select(active + ' ' + field)), null);
  }
  assert.deepEqual(requests, ['validate', 'validate', 'stage', 'validate']);
});
