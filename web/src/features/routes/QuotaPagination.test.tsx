import { QueryClient, QueryClientProvider, QueryObserver } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import {
  Children, isValidElement, useLayoutEffect, useState, type ComponentProps, type ReactElement, type ReactNode,
} from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import enBilling from '../../locales/en/billing.json';
import enCommon from '../../locales/en/common.json';
import enRoutes from '../../locales/en/routes.json';
import zhBilling from '../../locales/zh/billing.json';
import zhCommon from '../../locales/zh/common.json';
import zhRoutes from '../../locales/zh/routes.json';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, type SessionContextValue } from '../auth/useSession';
import { AdminQuotaSection, CreateGrantForm, QuotaSection } from './QuotaViews';
import { QuotaPagination } from './QuotaPagination';
import { invalidateQuota, QuotaChangedError, removeGrant, writePolicy, type QuotaPolicyResponse } from './quotaLifecycle';
import { createGrantPolicyReader, grantPolicyActor, type GrantPolicyChoice } from './useGrantPolicyChoice';
import { quotaPageKey, type QuotaPager } from './useQuotaPagination';

const api = vi.hoisted(() => ({ GET: vi.fn(), POST: vi.fn(), DELETE: vi.fn(), PATCH: vi.fn() }));
vi.mock('react', async (load) => ({ ...await load<typeof import('react')>(), useLayoutEffect: vi.fn() }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({ ...await load<typeof import('../../api/client')>(), apiClient: api }));

const resources = {
  en: { billing: enBilling, routes: enRoutes, common: enCommon },
  zh: { billing: zhBilling, routes: zhRoutes, common: zhCommon },
};
const i18n = createInstance();
const workspace = 'workspace-a';
const admin: MeResponse = { user_id: 'admin-a', tenant_id: workspace, role: 'super_admin', auth_method: 'cookie', scopes: [] };
type List = QuotaPager['list'];
let client: QueryClient;
let session: SessionContextValue;
let workspaceId: string | undefined;

function key(list: List, page = 1, who = admin, tenant = workspace) {
  const scope = { actor: grantPolicyActor(who)!, workspaceId: tenant, epoch: 0 };
  return quotaPageKey(list, { scope, page, per_page: list === 'picker' ? 50 : 10 });
}
function policy(n: number): QuotaPolicyResponse {
  return {
    id: 'policy-' + n, name: 'Plan ' + n, traffic_limit_bytes: 500,
    max_rules: 10, max_ports: 5, allow_udp: true, allow_direct: true, reset_cycle: 'none', cutoff_mode: 'hard_cut',
    allowed_ingress_group_ids: [], allowed_egress_group_ids: [],
  };
}
const grant = (n: number) => ({
  id: 'grant-' + n, workspace_id: workspace, read_only: false, policy_id: 'policy-' + n, total_bytes: 500, used_bytes: 125,
});
function data(list: List, page: number, total = 201) {
  const per_page = list === 'picker' ? 50 : 10;
  const start = (page - 1) * per_page;
  const items = Array.from({ length: Math.min(per_page, total - start) }, (_, i) =>
    list === 'grants' ? grant(start + i + 1) : policy(start + i + 1));
  return { items, page, per_page, total };
}
const ok = (value: unknown) => ({ data: { data: value }, response: new Response() });
type Section = ComponentProps<typeof QuotaSection> & { pagination: Record<List, QuotaPager> };
type Step = (props: Section) => void;

function children(node: ReactNode): ReactElement<{ children?: ReactNode; actions?: ReactElement<{ scope: GrantPolicyChoice }>;
  onClick?: () => void; disabled?: boolean; onChange?: (e: { target: { value: string } }) => void }>[] {
  return Children.toArray(node).flatMap((child) =>
    isValidElement<{ children?: ReactNode }>(child) ? [child, ...children(child.props.children)] : []);
}
const last = enBilling.quota.pagination.last;
const first = enBilling.quota.pagination.first;
function click(list: List, label: string): Step {
  return ({ pagination }) => {
    const nav = QuotaPagination({ pager: pagination[list] });
    const button = children(nav).find((node) => node.type === 'button' && node.props.children === label);
    if (button?.props.disabled || !button?.props.onClick) throw new Error('Missing active button ' + label);
    button.props.onClick();
  };
}

// Replay layout effects during the Node renderer's updates, so the real
// navigation and authorization checks see a committed view between clicks.
function render(...steps: Step[]) {
  const effects = vi.mocked(useLayoutEffect);
  let cleanups: (() => void)[] = [];
  function Driver() {
    const [step, advance] = useState(0);
    effects.mockClear();
    const view = AdminQuotaSection({ session, workspaceId });
    for (const cleanup of cleanups) cleanup();
    cleanups = [];
    for (const [effect] of effects.mock.calls) {
      const cleanup = effect();
      if (cleanup) cleanups.push(cleanup);
    }
    if (step < steps.length) {
      if (!view) throw new Error('Missing admin quota section');
      steps[step](view.props);
      advance(step + 1);
    }
    return view;
  }
  try {
    return renderToStaticMarkup(
      <I18nextProvider i18n={i18n}><QueryClientProvider client={client}><Driver /></QueryClientProvider></I18nextProvider>,
    );
  } finally {
    for (const cleanup of cleanups) cleanup();
  }
}

beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources });
  await i18n.changeLanguage('en');
  vi.resetAllMocks();
  client = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnMount: false } } });
  client.setQueryData(ME_QUERY_KEY, admin);
  workspaceId = workspace;
  session = {
    me: admin, status: 'authenticated', error: null, sessionExpired: false, hasHadSession: true,
    capabilities: [], login: vi.fn(), logout: vi.fn(),
  };
  for (const list of ['grants', 'policies', 'picker'] as const) client.setQueryData(key(list), data(list, 1));
  // React Query normally applies options in a passive effect after navigation.
  const optimistic = QueryObserver.prototype.getOptimisticResult;
  vi.spyOn(QueryObserver.prototype, 'getOptimisticResult').mockImplementation(function (this: QueryObserver, options) {
    this.setOptions(options);
    return optimistic.call(this, options);
  });
});

afterEach(() => {
  client.clear();
  vi.restoreAllMocks();
});

describe('admin quota server pagination', () => {
  it.each(['zh', 'en'] as const)('labels all three controls in %s and keeps cached choices unconfirmed', async (locale) => {
    await i18n.changeLanguage(locale);
    const { pagination, write } = resources[locale].billing.quota;
    const html = render();
    for (const label of [pagination.grants, pagination.policies, pagination.picker]) {
      expect(html).toContain('aria-label="' + label + '"');
    }
    expect(html).toContain(resources[locale].common.table.nextPage);
    expect(html).toContain(write.policyUnconfirmed);
    expect(html).not.toContain('<option value="policy-1">');
    expect(api.GET).not.toHaveBeenCalled();
  });

  it.each(['grants', 'policies', 'picker'] as const)('loads only the requested 201st %s row', async (list) => {
    const tail = list === 'picker' ? 5 : 21;
    const page = data(list, tail);
    const queryKey = key(list, tail);
    api.GET.mockResolvedValueOnce(ok(page));
    const pending = render(click(list, last), ({ pagination }) => {
      for (const name of ['grants', 'policies', 'picker'] as const) {
        expect(pagination[name].page).toBe(list === name ? tail : 1);
      }
    });
    expect(pending).toContain(enCommon.table.loading);
    if (list === 'grants') expect(pending).not.toContain('grant-1');
    if (list === 'policies') expect(pending).not.toContain('Plan 1');
    expect(client.getQueryCache().findAll()).toHaveLength(5);
    const query = client.getQueryCache().find({ queryKey, exact: true });
    const queryFn = query?.options.queryFn;
    if (typeof queryFn !== 'function') throw new Error('Missing registered page read');
    await client.fetchQuery({ queryKey, queryFn });
    expect(api.GET.mock.calls).toEqual([[
      list === 'grants' ? '/api/v1/quota-grants' : '/api/v1/quota-policies',
      { params: { query: { ...(list === 'grants' ? { workspace_id: workspace } : {}), page: tail, per_page: page.per_page } },
        signal: expect.any(AbortSignal) },
    ]]);
    const html = render(click(list, last));
    expect(html).toContain('Page ' + tail + ' of ' + tail + ', 201 rows');
    if (list === 'grants') expect(html).toContain('grant-201');
    if (list === 'policies') expect(html).toContain('Plan 201');
    expect(render(click(list, last), click(list, first))).not.toContain('Page ' + tail + ' of');
  });

  it.each(['grants', 'policies', 'picker'] as const)('retreats to the new last %s page after deletion', (list) => {
    const tail = list === 'picker' ? 5 : 21;
    client.setQueryData(key(list, tail), data(list, tail));
    client.setQueryData(key(list, tail - 1), data(list, tail - 1, 200));
    const html = render(click(list, last), () => {
      invalidateQuota(client, list === 'grants' ? 'grant' : 'policy');
      expect(client.getQueryState(key(list))?.isInvalidated).toBe(true);
      expect(client.getQueryState(key('picker'))?.isInvalidated).toBe(list !== 'grants');
      client.setQueryData(key(list, tail), data(list, tail, 200));
    });
    expect(html).toContain('Page ' + (tail - 1) + ' of ' + (tail - 1) + ', 200 rows');
    expect(html).not.toContain('Page ' + tail + ' of');
    expect(api.GET).not.toHaveBeenCalled();
  });

  it('lets workspace admins manage grants but only read global policies', () => {
    const manager = { ...admin, role: 'admin' };
    client.setQueryData(ME_QUERY_KEY, manager);
    session = { ...session, me: manager };
    for (const list of ['grants', 'policies', 'picker'] as const) client.setQueryData(key(list, 1, manager), data(list, 1));
    const html = render();
    const { write } = resources.en.billing.quota;
    expect(html).toContain(write.removeGrant);
    expect(html).toContain('Plan 1');
    expect(html).not.toContain(write.createPolicy);
    expect(html).not.toContain(write.editPolicy);
    expect(html).not.toContain(write.deletePolicy);
  });

  it('retires pending row confirmations before the next page commits', async () => {
    api.GET.mockResolvedValueOnce(ok(grant(1))).mockResolvedValueOnce(ok(policy(1)));
    const pending: Promise<unknown>[] = [];
    render((props) => {
      const view = QuotaSection(props);
      const rows = children(view).flatMap((node) => node.props.actions?.props.scope ?? []);
      const grantRow = rows[0];
      const policyRow = rows[props.grants.length];
      expect(grantRow.canWrite()).toBe(true);
      expect(policyRow.canWrite()).toBe(true);
      pending.push(removeGrant(grant(1), grantRow.canWrite), writePolicy(policy(1), 'delete', policyRow.canWrite));
      click('grants', last)(props);
      expect(grantRow.canWrite()).toBe(false);
      expect(policyRow.canWrite()).toBe(true);
      click('policies', last)(props);
      expect(policyRow.canWrite()).toBe(false);
    });
    for (const write of pending) await expect(write).rejects.toBeInstanceOf(QuotaChangedError);
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it('resets all pages on workspace and actor changes, including a return to the first workspace', () => {
    const navigate: Step = (props) => {
      for (const list of ['grants', 'policies', 'picker'] as const) click(list, last)(props);
    };
    const reset: Step = ({ pagination }) => {
      for (const pager of Object.values(pagination)) expect(pager.page).toBe(1);
    };
    render(navigate, () => { workspaceId = 'workspace-b'; }, reset,
      () => { workspaceId = workspace; }, reset, navigate, () => {
        const other = { ...admin, user_id: 'other' };
        client.setQueryData(ME_QUERY_KEY, other);
        session = { ...session, me: other };
      }, reset);
  });
});

it.each([false, true])('submits policy 201 only with a fresh picker page (invalidated=%s)', async (invalidate) => {
  const reader = createGrantPolicyReader(client);
  const stop = reader.subscribe(() => {});
  const scope = { actor: grantPolicyActor(admin)!, workspaceId: workspace, epoch: reader.getActorEpoch() };
  const view = { scope, page: 5, per_page: 50 };
  const queryKey = quotaPageKey('picker', view);
  api.GET.mockResolvedValueOnce(ok(data('picker', 5)));
  api.POST.mockResolvedValueOnce(ok(grant(201)));
  try {
    await client.fetchQuery({ queryKey, queryFn: () => reader.read(view) });
    const choice: GrantPolicyChoice = {
      key: 'admin', status: 'ready', options: reader.current(view), current: () => reader.current(view),
      canWrite: () => true, ownsDraft: () => true,
    };
    let cleanup: ReturnType<Parameters<typeof useLayoutEffect>[0]>;
    function Driver() {
      const [step, advance] = useState(0);
      const effects = vi.mocked(useLayoutEffect);
      effects.mockClear();
      const form = CreateGrantForm({ choice, workspaceId: workspace });
      const fields = children(form);
      if (step === 0) {
        cleanup = effects.mock.calls[0][0]();
        fields.find((node) => node.type === 'select')?.props.onChange?.({ target: { value: 'policy-201' } });
        fields.find((node) => node.type === 'input')?.props.onChange?.({ target: { value: '500' } });
        advance(1);
      } else if (step === 1) {
        expect(fields.find((node) => node.type === 'button')?.props.disabled).toBe(false);
        if (invalidate) void client.invalidateQueries({ queryKey: ['quota-policies'] });
        form.props.onSubmit({ preventDefault: vi.fn() });
        advance(2);
        if (typeof cleanup === 'function') cleanup();
      }
      return form;
    }
    const html = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}><QueryClientProvider client={client}><Driver /></QueryClientProvider></I18nextProvider>,
    );
    expect(html).toContain('Plan 201');
    expect(api.POST.mock.calls).toEqual(invalidate ? [] : [[
      '/api/v1/quota-grants', { body: { workspace_id: workspace, policy_id: 'policy-201', total_bytes: 500 } },
    ]]);
  } finally {
    stop();
  }
});
