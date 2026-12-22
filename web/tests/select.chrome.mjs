// Isolated, synthetic loopback session for the production bundle. Built-in Node APIs only.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const user = {
  user_id: 'ad63c7c9-622f-4f10-bad7-7ba5ec7a8371', tenant_id: '931a7c16-0b07-48ba-9166-2393a8421b28',
  role: 'super_admin', scopes: ['system.admin', 'diag:run'], auth_method: 'cookie-session',
};
const nodes = ['Tokyo', 'Frankfurt', 'Seattle', 'Paris'].map((name, i) => ({
  id: '931a7c16-0b07-48ba-9166-2393a8421b2' + i, name, origin: 'local', status: i ? 'online' : 'offline',
  billing_reset_day: 1, billing_timezone: 'UTC', config_version: i + 1, tunnel_endpoint: { addr: name.toLowerCase() + '.example', port: 443 },
}));

const groups = [{
  id: '22222222-2222-4222-8222-222222222222', name: 'group'.repeat(24), role: 'ingress',
  multiplier_bps: 10000, overhead_factor_bps: 10000, multiplier_mode: 'ingress_only',
}];

async function fixture() {
  const base = '/test';
  const boot = { secretBasePath: base, defaultLocale: 'zh' };
  const html = (await readFile('dist/index.html', 'utf8'))
    .replace('__RELVO_ASSET_BASE__', base)
    .replace('__RELVO_BOOT__', JSON.stringify(boot));
  return async ({ requestId, request }) => {
    const url = new URL(request.url);
    const path = url.pathname.slice(base.length);
    const send = (body, type = 'application/json') => {
      const payload = type === 'application/json' ? JSON.stringify({ data: body }) : body;
      return { requestId, responseCode: 200,
        responseHeaders: [{ name: 'Content-Type', value: type }],
        body: Buffer.from(payload).toString('base64'),
      };
    };
    if (/^\/assets\/[\w.-]+\.(css|js)$/.test(path)) {
      return send(await readFile('dist' + path), path.endsWith('.css') ? 'text/css' : 'text/javascript');
    }
    if (path === '/api/v1/auth/me') return send(user);
    if (path === '/api/v1/auth/sessions') return send([]);
    if (path === '/api/v1/settings/agent') return send({ host: 'agent.example.com', port: 9443, configured: true, suggested_ip: null });
    if (path === '/api/v1/auth/security-settings') return send({ registration_mode: 'admin_only', invite_ttl_hours: 24, alert_smtp_port: 587 });
    if (path === '/api/v1/capabilities') return send({ capabilities: [] });
    if (path.startsWith('/api/')) {
      const items = path === '/api/v1/nodes' ? nodes : path === '/api/v1/node-groups' ? groups : [];
      return send({ items, total: items.length, page: 1, per_page: Number(url.searchParams.get('per_page') ?? 20) });
    }
    return send(html, 'text/html');
  };
}

export async function chrome(t) {
  assert.ok(process.env.CHROME_PATH, 'Specify CHROME_PATH for this standalone test');
  const response = await fixture();
  const profile = await mkdtemp(join(tmpdir(), 'relvo-select-'));
  const browser = spawn(process.env.CHROME_PATH, [
    '--headless', '--incognito', '--disable-background-networking', '--no-first-run',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--remote-debugging-pipe',
    ...(process.getuid() === 0 ? ['--no-sandbox'] : []), '--user-data-dir=' + profile, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
  let disposed = false;
  t.after(async () => {
    disposed = true;
    if (browser.pid && browser.exitCode === null && browser.signalCode === null) {
      const exited = once(browser, 'exit');
      browser.kill();
      await exited;
    }
    await rm(profile, { recursive: true, force: true, maxRetries: 4 });
  });
  // DevTools pipe frames are NUL-delimited. Ignore event messages without a request id.
  let serial = 0, sessionId, buffer = '';
  const requests = new Map();
  browser.stdio[4].setEncoding('utf8').on('data', (chunk) => {
    const messages = (buffer + chunk).split('\0');
    buffer = messages.pop();
    for (const message of messages) {
      const { id, result, error, method, params } = JSON.parse(message);
      if (method === 'Fetch.requestPaused') {
        // Navigation can cancel an intercepted read while the fixture loads
        // an asset. A late reply for a closed tab is no longer actionable.
        response(params).then(reply => disposed ? undefined : send('Fetch.fulfillRequest', reply))
          .catch(error => {
            if (disposed || /^Invalid InterceptionId|^Inspected target navigated or closed/.test(error.message)) return;
            throw error;
          });
        continue;
      }
      const request = requests.get(id);
      if (!request) continue;
      requests.delete(id);
      if (error) request.reject(new Error(error.message));
      else request.resolve(result);
    }
  });
  const send = (method, params = {}) => {
    const id = ++serial;
    const request = Promise.withResolvers();
    requests.set(id, request);
    browser.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
    return request.promise;
  };
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  ({ sessionId } = await send('Target.attachToTarget', { targetId, flatten: true }));
  await send('Fetch.enable');
  await send('Page.enable');
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    assert.ok(!exceptionDetails, exceptionDetails?.exception?.description);
    return result.value;
  };
  const wait = async (condition) => {
    for (let i = 0; i < 150; i++) {
      try {
        if (await evaluate('Boolean(' + condition + ')')) return;
      } catch (error) {
        if (!/^Inspected target navigated or closed|^Execution context was destroyed/.test(error.message)) throw error;
      }
      await delay(20);
    }
    assert.fail('Timed out waiting for ' + condition);
  };
  const press = async (key) => {
    for (const type of ['rawKeyDown', 'keyUp']) {
      await send('Input.dispatchKeyEvent', { type, key, code: key, windowsVirtualKeyCode: { Enter: 13, Escape: 27, ArrowDown: 40, End: 35 }[key] });
    }
  };
  const click = async (selector) => {
    const point = await evaluate(`(() => {
      const target = document.querySelector('${selector}');
      target.scrollIntoView({ block: 'nearest' });
      const box = target.getBoundingClientRect();
      return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
    })()`);
    for (const type of ['mousePressed', 'mouseReleased']) {
      await send('Input.dispatchMouseEvent', { ...point, type, button: 'left', clickCount: 1 });
    }
  };
  const navigate = (path) => send('Page.navigate', { url: 'http://127.0.0.1/test' + path });
  const resize = (width, height) => send('Emulation.setDeviceMetricsOverride', { width, height, mobile: false, deviceScaleFactor: 1 });
  return { send, evaluate, wait, press, click, navigate, resize };
}
