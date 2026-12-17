import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter, matchRoutes, useRoutes } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError } from '../../api/client';
import zhAuth from '../../locales/zh/auth.json';
import zhCommon from '../../locales/zh/common.json';
import { registrationErrorMessageKey, submitRegistration } from '../account/registration';
import { PUBLIC_AUTH_ROUTES } from './publicAuthRoutes';

const PANEL_BASE = '/fixture-panel';
const wire = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));

// Provide a manual factory for the browser alias in the Node test runner.
vi.mock('@/lib/boot', () => ({
  getBootConfig: () => ({
    secretBasePath: '/fixture-panel',
    apiBasePath: '/api/v1',
    siteTitle: 'Relvo',
  }),
}));

vi.mock('./useSession', () => ({
  useSession: () => ({ status: 'unauthenticated', login: vi.fn() }),
}));

vi.mock('../../api/client', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../api/client')>(),
  apiClient: { GET: wire.get, POST: wire.post },
}));

function PublicRoutes() {
  return useRoutes(PUBLIC_AUTH_ROUTES);
}

async function renderAnonymous(path: string) {
  const i18n = createInstance();
  await i18n.init({
    lng: 'zh',
    resources: { zh: { auth: zhAuth, common: zhCommon } },
    defaultNS: 'common',
  });
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <MemoryRouter basename={PANEL_BASE} initialEntries={[`${PANEL_BASE}${path}`]}>
        <PublicRoutes />
      </MemoryRouter>
    </I18nextProvider>,
  );
}

beforeEach(() => {
  wire.get.mockReset();
  wire.post.mockReset();
});

describe('anonymous registration entry', () => {
  it('links from login and keeps first-time CLI setup separate', async () => {
    const login = await renderAnonymous('/login');
    expect(login).toContain(`href="${PANEL_BASE}/register"`);
    expect(login).toContain(zhAuth.login.registerLink);
    expect(login).toContain(`href="${PANEL_BASE}/setup"`);
    const setup = await renderAnonymous('/setup');
    expect(setup).toContain(zhAuth.setup.body);
    expect(setup).not.toContain('<form');
    expect(wire.get).not.toHaveBeenCalled();
    expect(wire.post).not.toHaveBeenCalled();
  });

  it('renders an invitation-capable form without a signed-in settings page', async () => {
    const html = await renderAnonymous('/register');
    expect(html).toContain(zhAuth.register.title);
    expect(html).toContain(zhAuth.register.policy);
    expect(html).toContain(zhAuth.register.invite);
    expect(html).toMatch(/autocomplete="new-password"/i);
    expect(html).toContain(`href="${PANEL_BASE}/login"`);
    expect(matchRoutes(PUBLIC_AUTH_ROUTES, '/settings')).toBeNull();
    expect(matchRoutes(PUBLIC_AUTH_ROUTES, '/account/security')).toBeNull();
    expect(wire.get).not.toHaveBeenCalled();
    expect(wire.post).not.toHaveBeenCalled();
  });
});

describe('ordinary user registration', () => {
  const email = 'new.member@example.test';
  const password = 'sample passphrase 123 ';
  const account = { email, user_id: 'fixture-user', workspace_id: 'fixture-workspace' };

  it.each([
    { mode: 'open', submittedCode: '  ', code: {} },
    { mode: 'invite-only', submittedCode: ' fixture-invitation ', code: { invite_code: 'fixture-invitation' } },
  ])('submits the existing POST once in $mode mode, with no session request', async ({ submittedCode, code }) => {
    wire.post.mockResolvedValue({
      data: { data: account },
      response: new Response(null, { status: 201 }),
    });
    await expect(submitRegistration(` ${email} `, password, submittedCode)).resolves.toEqual(account);
    expect(wire.post).toHaveBeenCalledTimes(1);
    expect(wire.post).toHaveBeenCalledWith('/api/v1/auth/register', {
      body: { email, password, ...code },
    });
    expect(wire.get).not.toHaveBeenCalled();
  });

  it('honors a server refusal and does not silently retry or sign in', async () => {
    wire.post.mockResolvedValue({
      error: { code: 'FORBIDDEN', message: 'Registration is disabled' },
      response: new Response(null, { status: 403 }),
    });
    const failure = await submitRegistration(email, password, '').catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(ApiClientError);
    expect(registrationErrorMessageKey(failure)).toEqual({ ns: 'auth', key: 'register.refused' });
    expect(zhAuth.register.refused).toContain('已关闭自助注册');
    expect(wire.post).toHaveBeenCalledTimes(1);
    expect(wire.get).not.toHaveBeenCalled();
  });

  it('uses the same public error for ordinary rejected details and an unusable invite', () => {
    const key = (message: string) =>
      registrationErrorMessageKey(new ApiClientError({ code: 'BAD_REQUEST', status: 400, message }));
    expect(key('Registration could not be completed')).toEqual({
      ns: 'auth',
      key: 'register.notCompleted',
    });
    expect(key('Invalid invitation details')).toEqual(key('Registration could not be completed'));
  });
});
