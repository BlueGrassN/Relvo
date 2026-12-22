// Run against either built bundle using the existing isolated CDP harness.
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { chrome } from './select.chrome.mjs';

function install({ role, scopes, tenant, mode, locale, denied, overview, access, capabilities, alerts }) {
  localStorage.setItem('relvo.locale', locale);
  const user_id = 'ad63c7c9-622f-4f10-bad7-7ba5ec7a8371';
  const tenant_id = tenant ? '931a7c16-0b07-48ba-9166-2393a8421b28' : null;
  const otherId = '6c6e1d57-df1b-48e2-9dde-2db2ec572ca4';
  const invited = { user_id: otherId, workspace_id: '2582bb36-4e71-41d3-9f64-e846d28eabdc' };
  const created_at = '2026-07-06T08:20:00Z';
  const expires_at = '2099-10-31T08:20:00Z';
  const code = 'one-time-fixture';
  const policy = { registration_mode: mode, invite_ttl_hours: 24, alert_smtp_port: 587,
    alert_tg_enabled: false, alert_webhook_enabled: false, alert_smtp_enabled: false, ...alerts };
  const invites = [
    { id: 'dd599164-b8d6-4b55-94cf-6a6b676124ad', created_at, expires_at },
    { id: '076982a5-2e48-4dcc-861a-21f2bf765b95', created_at, used_by: otherId, used_at: created_at, expires_at },
  ];
  window.calls = [];
  window.issued = 0;
  let signedIn = role !== 'anonymous';
  let otherLive = true;
  document.cookie = 'relvo_csrf=fixture; Path=/';
  const nativeFetch = window.fetch;
  window.fetch = async (...args) => {
    const request = new Request(...args);
    const { pathname, searchParams } = new URL(request.url);
    const path = pathname.replace(/^\/test\/api\/v1/, '');
    const method = request.method;
    if (access && (path === '/quota-grants' || path === '/routes')) {
      window.calls.push({ path, method, query: Object.fromEntries(searchParams) });
      const action = path === '/quota-grants' ? 'grant' : 'rule';
      const status = access[action].shift();
      if (status === 'hold') await new Promise(resolve => { window.releaseRead = resolve; });
      if (status === 'wrong') {
        return Response.json({ data: { page: 1, per_page: 1, total: 1,
          items: [{ id: otherId, workspace_id: tenant_id, remark: 'unrelated data' }] } });
      }
      if (status === 200 || status === 'hold') return Response.json({ data: { page: 1, per_page: 1, total: 0, items: [] } });
      const code = status === 403 ? 'FORBIDDEN' : status === 401 ? 'UNAUTHORIZED' : 'INTERNAL_ERROR';
      return Response.json({ code, message: 'private error' }, { status: status ?? 500 });
    }
    if (overview && Object.hasOwn(overview, path)) {
      const items = overview[path];
      if (path.endsWith('/members')) return Response.json({ data: items });
      return Response.json({ data: { items, total: items.length, page: 1, per_page: 20 } });
    }
    if (path === '/capabilities' && capabilities) return Response.json({ data: { capabilities } });
    if (path === '/nodes') return Response.json({ data: { items: [], total: 0, page: 1, per_page: 20 } });
    if (!path.startsWith('/auth/')) return nativeFetch(request);

    const body = request.body ? await request.json() : undefined;
    window.calls.push({ path, method, query: Object.fromEntries(searchParams),
      fields: body ? Object.keys(body) : [], csrf: request.headers.get('x-csrf-token') });
    const ok = (data, status = 200) => Response.json({ data }, { status });
    const fail = (code, status) => Response.json({ code, message: 'unlocalized fixture' }, { status });
    const me = { user_id, tenant_id, role, scopes, auth_method: 'cookie-session' };
    switch (path) {
      case '/auth/me': return signedIn ? ok(me) : fail('UNAUTHORIZED', 401);
      case '/security/ca':
        return ok({ phase:'stable', generation:'1', active_sha256:'a'.repeat(64), secondary_sha256:null, enrolled:0, waiting:[] });
      case '/auth/alerts/test':
        if (method !== 'POST' || !alerts) return fail('FORBIDDEN', 403);
        window.calls.at(-1).channel = body.channel;
        if (body.channel === 'smtp') return fail('RATE_LIMITED', 429);
        return ok({ channel: body.channel, audit_id: crypto.randomUUID(),
          status: body.channel === 'telegram' ? 'accepted' : 'unavailable' });
      case '/auth/security-settings':
        if (denied) return fail('FORBIDDEN', 403);
        if (method === 'PUT') Object.assign(policy, body);
        return ok(policy);
      case '/auth/invites':
        if (denied) return fail('FORBIDDEN', 403);
        if (method === 'POST') {
          const row = { id: crypto.randomUUID(), created_at, expires_at };
          invites.unshift(row);
          window.issued++;
          return ok({ id: row.id, expires_at, code });
        }
        return ok({ items: invites });
      case '/auth/register':
        if (policy.registration_mode === 'admin_only') return fail('FORBIDDEN', 403);
        if (policy.registration_mode === 'invite_only' && body?.invite_code !== code) return fail('BAD_REQUEST', 400);
        if (body.password !== 'Synthetic secret 123') return fail('BAD_REQUEST', 400);
        return ok({ ...invited, email: body.email }, 201);
      case '/auth/sessions': {
        const id = searchParams.get('user_id');
        const row = { ...me, user_id: id, id: otherId, created_at, expires_at };
        return ok(id === user_id || otherLive ? [row] : []);
      }
      case '/auth/sessions/revoke-all':
        if (body.user_id === user_id) signedIn = false;
        if (body.user_id === otherId) otherLive = false;
        return ok({ revoked_count: 1 });
      default:
        if (method === 'DELETE' && path.startsWith('/auth/invites/')) {
          const i = invites.findIndex(row => path.endsWith(row.id));
          if (i !== -1) invites.splice(i, 1);
          return ok({});
        }
        return fail('NOT_FOUND', 404);
    }
  };
}

export async function accounts(t) {
  const browser = await chrome(t);
  const { send, evaluate, navigate, wait } = browser;
  const click = async selector => {
    await wait('document.getAnimations().every(a => !Number.isFinite(a.effect.getTiming().iterations) || a.playState !== "running")');
    await browser.click(selector);
  };
  let id;
  const load = async (path, options = {}) => {
    if (id) await send('Page.removeScriptToEvaluateOnNewDocument', { identifier: id });
    const config = { role: 'super_admin', scopes: ['system.admin', 'diag:run'], tenant: true,
      mode: 'invite_only', locale: 'zh', ...options };
    const result = await send('Page.addScriptToEvaluateOnNewDocument', {
      source: '(' + install + ')(' + JSON.stringify(config) + ')',
    });
    id = result.identifier;
    await evaluate('window.oldPage = true');
    await navigate(path);
    await wait('!window.oldPage && document.querySelector("h1")');
  };
  const shortcut = async () => {
    for (const type of ['rawKeyDown', 'keyUp']) {
      await send('Input.dispatchKeyEvent', { type, key: 'k', code: 'KeyK', windowsVirtualKeyCode: 75, modifiers: 2 });
    }
  };
  const type = async (selector, text) => {
    await evaluate('document.querySelector(' + JSON.stringify(selector) + ').focus()');
    await send('Input.insertText', { text });
  };
  const screenshot = async (name) => {
    if (!process.env.ACCOUNTS_SHOTS) return;
    await evaluate('new Promise(resolve => setTimeout(resolve, 740))');
    const { data } = await send('Page.captureScreenshot');
    await writeFile(join(process.env.ACCOUNTS_SHOTS, name + '.png'), Buffer.from(data, 'base64'));
  };
  return { ...browser, load, shortcut, type, screenshot, click, wait };
}
