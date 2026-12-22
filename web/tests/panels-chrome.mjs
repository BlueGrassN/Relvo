// Standalone browser checks against an npm run build bundle. No browser library required.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

export async function chrome(t, serve, defaultLocale = 'en') {
  assert.ok(process.env.CHROME_PATH, 'Set CHROME_PATH for standalone browser tests');
  const mount = '/console';
  const html = (await readFile('dist/index.html', 'utf8'))
    .replace('__RELVO_ASSET_BASE__', mount)
    .replace('__RELVO_BOOT__', JSON.stringify({ secretBasePath: mount, defaultLocale }));
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname.slice(mount.length);
    if (/^\/assets\/[\w.-]+\.(css|js)$/.test(path)) {
      res.setHeader('Content-Type', path.endsWith('js') ? 'text/javascript' : 'text/css');
      return res.end(await readFile('dist' + path));
    }
    if (req.headers.accept?.includes('text/html')) {
      res.setHeader('Content-Type', 'text/html');
      res.setHeader('Set-Cookie', 'relvo_csrf=test-only; SameSite=Lax; Path=/');
      return res.end(html);
    }
    res.setHeader('Content-Type', 'application/json');
    let body = '';
    for await (const data of req) body += data;
    const data = await serve(path, url.searchParams, req.method, body, res);
    if (data === undefined) res.statusCode = 404;
    res.end(JSON.stringify(data === undefined ? {} : data));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const profile = await mkdtemp(join(tmpdir(), 'relvo-panels-'));
  const browser = spawn(process.env.CHROME_PATH, ['--headless', '--incognito', '--disable-sync', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--no-first-run', '--disable-background-networking',
    ...(process.getuid() === 0 ? ['--no-sandbox'] : []), '--user-data-dir=' + profile,
    '--remote-debugging-port=0', 'about:blank'], { stdio: 'ignore' });
  t.after(async () => {
    server.close();
    server.closeAllConnections();
    if (browser.exitCode === null && browser.signalCode === null) {
      const exited = once(browser, 'exit');
      browser.kill();
      await exited;
    }
    await rm(profile, { recursive: true, force: true, maxRetries: 4 });
  });
  const until = async (fn, label) => {
    for (let i = 0; i < 150; i++) {
      const value = await fn();
      if (value) return value;
      await delay(20);
    }
    throw new Error('Timed out waiting for ' + label);
  };
  const port = await until(() => readFile(join(profile, 'DevToolsActivePort'), 'utf8')
    .then((text) => text.split('\n')[0], () => ''), 'Chrome startup');
  const target = await until(async () =>
    (await (await fetch('http://127.0.0.1:' + port + '/json/list')).json())
      .find((entry) => entry.type === 'page'), 'Chrome tab');
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await once(socket, 'open');
  const requests = new Map();
  let seq = 0;
  socket.onmessage = ({ data }) => {
    const { id, result, error } = JSON.parse(data);
    const job = requests.get(id);
    if (!job) return;
    requests.delete(id);
    if (error) job.reject(new Error(error.message));
    else job.resolve(result);
  };
  const send = (method, params) => {
    const job = Promise.withResolvers();
    requests.set(++seq, job);
    socket.send(JSON.stringify({ id: seq, method, params }));
    return job.promise;
  };
  const run = async (expression) => {
    const reply = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (reply.exceptionDetails) throw new Error(expression + ' — ' + reply.exceptionDetails.exception.description);
    return reply.result.value;
  };
  const wait = (expr) => until(() => run('Boolean(' + expr + ')').catch(error => {
    // A reload may invalidate the execution context between two checks.
    if (/^Inspected target navigated or closed|^Execution context was destroyed/.test(error.message)) return false;
    throw error;
  }), expr);
  const width = (width, height = 840) => send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  const shot = async (name) => {
    if (!process.env.PANEL_SHOTS) return;
    const { data } = await send('Page.captureScreenshot', { format: 'png' });
    await writeFile(join(process.env.PANEL_SHOTS, name + '.png'), Buffer.from(data, 'base64'));
  };
  const visit = async (route, ready) => {
    const url = 'http://127.0.0.1:' + server.address().port + mount + route;
    await send('Page.navigate', { url });
    await wait('location.href === ' + JSON.stringify(url) + ' && document.querySelector(' + JSON.stringify(ready) + ')');
  };
  const click = async (selector) => {
    const button = 'document.querySelector(' + JSON.stringify(selector) + ')';
    await wait(button);
    const { x, y } = await run(`((button) => {
      // Centering an already visible popover item scrolls its anchor and shifts
      // the popover after measurement, so the click can hit another action.
      button.scrollIntoView({ block: button.closest(':popover-open') ? 'nearest' : 'center', behavior: 'instant' });
      const rect = button.getBoundingClientRect();
      return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
    })(${button})`);
    for (const type of ['mousePressed', 'mouseReleased']) {
      await send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 });
    }
  };
  const esc = async () => {
    for (const type of ['rawKeyDown', 'keyUp']) {
      await send('Input.dispatchKeyEvent', { type, key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    }
  };
  return { click, esc, run, send, shot, visit, wait, width };
}

// Exercise the actual scrolling surface. A flex fieldset can paint its content
// through the footer even though its own bounding box appears to fit.
export async function checkPanelField(browser, selector) {
  const { run, send, shot, width } = browser;
  const field = JSON.stringify(selector);
  for (const [w, h] of [[320, 720], [1280, 820]]) {
    await width(w, h);
    await run('document.querySelector("dialog:modal [data-initial-focus]").focus()');
    const focused = 'document.activeElement.matches(' + field + ')';
    for (let i = 0; i < 18 && !await run(focused); i++) {
      for (const type of ['rawKeyDown', 'keyUp']) {
        await send('Input.dispatchKeyEvent', { type, key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 });
      }
    }
    assert.ok(await run(focused), 'Tab reaches ' + selector);
    const visible = `(() => {
      const body = document.querySelector('dialog:modal .rv-panel-body');
      const foot = document.querySelector('dialog:modal .rv-panel-foot').getBoundingClientRect();
      const bounds = body.getBoundingClientRect();
      const input = body.querySelector(${field});
      const rect = input.getBoundingClientRect();
      return body.scrollWidth <= body.clientWidth && bounds.bottom <= foot.top + 1
        && rect.top >= bounds.top && rect.bottom <= bounds.bottom && foot.bottom <= innerHeight
        && document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2) === input;
    })()`;
    assert.ok(await run(visible), selector + ' visible on focus at ' + w);
    await run('((body) => { body.scrollTop = body.scrollHeight; })(document.querySelector("dialog:modal .rv-panel-body"))');
    assert.ok(await run(visible), selector + ' visible above actions at ' + w);
    if (w === 320) assert.ok(await run('document.querySelector("dialog:modal .rv-panel-body").scrollTop > 0'));
    await shot(selector.slice(1) + '-' + w);
  }
}
