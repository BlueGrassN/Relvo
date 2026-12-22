import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { Children, isValidElement, useState, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import enBilling from '../../locales/en/billing.json';
import zhBilling from '../../locales/zh/billing.json';
import enRoutes from '../../locales/en/routes.json';
import zhRoutes from '../../locales/zh/routes.json';
import { GrantActions } from './GrantActions';
import { QuotaPolicyActions, QuotaPolicyForm } from './QuotaPolicyActions';
import { PolicySummary, QuotaSection } from './QuotaViews';
import {
  invalidateQuota, policyChanges, policyDraft, policyValues, QuotaChangedError, removeGrant, writePolicy,
  type QuotaGrantResponse, type QuotaPolicyResponse,
} from './quotaLifecycle';
import type { GrantPolicyChoice } from './useGrantPolicyChoice';

const api = vi.hoisted(() => ({ GET: vi.fn(), DELETE: vi.fn(), PATCH: vi.fn() }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: api,
}));

const policy: QuotaPolicyResponse = {
  id: 'policy/a', name: ' Alpha ', traffic_limit_bytes: 3000,
  max_rules: 7, max_ports: 12, allow_direct: true, allow_udp: false, cutoff_mode: 'hard_cut', reset_cycle: 'monthly',
  allowed_ingress_group_ids: ['group-a'], allowed_egress_group_ids: ['group-b'],
};
const grant: QuotaGrantResponse = {
  id: 'grant/a', workspace_id: 'workspace-a', read_only: false, policy_id: policy.id, total_bytes: 1000, used_bytes: 300,
};
const scope: GrantPolicyChoice = {
  key: 'admin', current: () => [], options: [], status: 'ready', ownsDraft: () => true, canWrite: () => true,
};
const policyPath = '/api/v1/quota-policies/policy%2Fa';
const grantPath = '/api/v1/quota-grants/grant%2Fa';
const ok = (data: unknown) => ({ data: { data }, response: new Response() });
const deleted = () => ({ response: new Response(null, { status: 204 }) });
const current = () => true;
const i18n = createInstance();
const resources = { en: { billing: enBilling, routes: enRoutes }, zh: { billing: zhBilling, routes: zhRoutes } };

beforeEach(async () => {
  vi.resetAllMocks();
  if (!i18n.isInitialized) await i18n.init({ resources, lng: 'en' });
  await i18n.changeLanguage('en');
});

describe('quota writes against the panel contract', () => {
  it('rereads and patches only genuinely changed fields without clearing group lists or optional limits', async () => {
    const draft = policyDraft(policy);
    draft.allow_udp = true;
    draft.max_rules = '0';
    draft.max_ports = '012';
    draft.reset_cycle = 'rolling_30d';
    draft.cutoff_mode = 'graceful_drain';
    const values = policyValues(draft);
    if (!values) throw new Error('Unexpected invalid draft');
    const patch = policyChanges(policy, values);
    expect(patch).toEqual({ max_rules: 0, allow_udp: true, reset_cycle: 'rolling_30d', cutoff_mode: 'graceful_drain' });
    api.GET.mockResolvedValueOnce(ok(policy));
    api.PATCH.mockResolvedValueOnce(ok({ ...policy, ...patch }));
    await writePolicy(policy, patch, current);
    expect(api.GET.mock.calls).toEqual([[policyPath]]);
    expect(api.PATCH.mock.calls).toEqual([[policyPath, { body: patch }]]);
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it.each(['hard_cut', 'graceful_drain'] as const)('uses only current policy fields for %s', mode => {
    const values = policyValues({ ...policyDraft(), name: 'Starter', cutoff_mode: mode });
    expect(values).toEqual({ name: 'Starter', traffic_limit_bytes: 0, max_rules: 0, max_ports: 0,
      allow_direct: true, allow_udp: true, cutoff_mode: mode, reset_cycle: 'none' });
  });

  it('avoids a write after reverting a change', async () => {
    const values = policyValues(policyDraft(policy));
    if (!values) throw new Error('Unexpected invalid draft');
    const patch = policyChanges(policy, values);
    expect(patch).toEqual({});
    await expect(writePolicy(policy, patch, current)).rejects.toThrow();
    expect(api.GET).not.toHaveBeenCalled();
    expect(api.PATCH).not.toHaveBeenCalled();
  });

  it.each([
    ['name', ' '], ['max_rules', '2147483648'], ['max_ports', '-1'], ['max_ports', '0.1'],
    ['traffic_limit_bytes', '9007199254740992'], ['traffic_limit_bytes', ''], ['traffic_limit_bytes', '1e3'],
  ])('rejects invalid %s [%s]', (field, value) => {
    expect(policyValues({ ...policyDraft(policy), [field]: value })).toBeNull();
  });

  it('requires exact policy and grant confirmation before deleting, and accepts a 204 without an envelope', async () => {
    api.GET.mockResolvedValueOnce(ok(policy)).mockResolvedValueOnce(ok(grant));
    api.DELETE.mockResolvedValueOnce(deleted()).mockResolvedValueOnce(deleted());
    await writePolicy(policy, 'delete', current);
    await removeGrant(grant, current);
    expect(api.GET.mock.calls).toEqual([[policyPath], [grantPath]]);
    expect(api.DELETE.mock.calls).toEqual([[policyPath], [grantPath]]);
  });

  it('does not infer a completed deletion from a 202', async () => {
    api.GET.mockResolvedValueOnce(ok(grant));
    api.DELETE.mockResolvedValueOnce({ response: new Response(null, { status: 202 }) });
    await expect(removeGrant(grant, current)).rejects.toThrow();
  });

  it('keeps the typed conflict from deleting an in-use policy', async () => {
    api.GET.mockResolvedValueOnce(ok(policy));
    api.DELETE.mockResolvedValueOnce({
      error: { code: 'CONFLICT', message: 'fixture-only', params: {} }, response: new Response(null, { status: 409 }),
    });
    await expect(writePolicy(policy, 'delete', current)).rejects.toMatchObject({ code: 'CONFLICT', status: 409 });
    expect(api.DELETE.mock.calls).toEqual([[policyPath]]);
  });

  it.each([{ id: 'elsewhere' }, { name: 'Other' }, { allowed_ingress_group_ids: [] }])(
    'refuses stale policy edits and deletions on changed fields %j', async (change) => {
      api.GET.mockResolvedValue(ok({ ...policy, ...change }));
      await expect(writePolicy(policy, { name: 'Beta' }, current)).rejects.toBeInstanceOf(QuotaChangedError);
      await expect(writePolicy(policy, 'delete', current)).rejects.toBeInstanceOf(QuotaChangedError);
      expect(api.PATCH).not.toHaveBeenCalled();
      expect(api.DELETE).not.toHaveBeenCalled();
    },
  );

  it.each([{ id: 'grant-b' }, { workspace_id: 'workspace-b' }, { policy_id: 'policy-b' }, { total_bytes: 2 }, { read_only: true }, { read_only: undefined }])(
    'refuses a grant removal on changed fields %j', async (change) => {
      api.GET.mockResolvedValueOnce(ok({ ...grant, ...change }));
      await expect(removeGrant(grant, current)).rejects.toBeInstanceOf(QuotaChangedError);
      expect(api.DELETE).not.toHaveBeenCalled();
    },
  );

  it('blocks pending reads from writing after the confirmation owner changes', async () => {
    api.GET.mockResolvedValueOnce(ok(policy)).mockResolvedValueOnce(ok(policy)).mockResolvedValueOnce(ok(grant));
    let owned = true;
    const owner = () => owned;
    const pending = [writePolicy(policy, { max_rules: 2 }, owner), writePolicy(policy, 'delete', owner), removeGrant(grant, owner)];
    owned = false;
    for (const job of pending) await expect(job).rejects.toBeInstanceOf(QuotaChangedError);
    expect(api.PATCH).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it('refreshes grant lists and dashboard balances without invalidating unrelated policy drafts', () => {
    const client = new QueryClient();
    const keys = [['quota-grants', grant.workspace_id], ['dashboard', 'grants', grant.workspace_id], ['quota-policies']];
    for (const key of keys) client.setQueryData(key, []);
    invalidateQuota(client, 'grant');
    expect(keys.map((key) => client.getQueryState(key)?.isInvalidated)).toEqual([true, true, false]);
    invalidateQuota(client, 'policy');
    expect(client.getQueryState(['quota-policies'])?.isInvalidated).toBe(true);
    client.clear();
  });
});

function render(view: ReactNode) {
  const client = new QueryClient();
  try {
    return renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <QueryClientProvider client={client}>{view}</QueryClientProvider>
      </I18nextProvider>,
    );
  } finally {
    client.clear();
  }
}

type Control = ReactElement<{ children?: ReactNode; onClick?: () => void }>;
function click(tree: ReactNode, label: string): boolean {
  return Children.toArray(tree).some((node) => {
    if (!isValidElement<Control['props']>(node)) return false;
    if (node.type === 'button' && node.props.children === label && node.props.onClick) {
      node.props.onClick();
      return true;
    }
    return click(node.props.children, label);
  });
}

// Exercise the actual first-click and cancellation handlers in the Node renderer.
function drive(kind: 'policy' | 'grant', labels: string[]) {
  const Action = kind === 'grant' ? GrantActions : QuotaPolicyActions;
  function Driver() {
    const [step, setStep] = useState(0);
    const view = Action({ policy, grant, scope });
    if (step < labels.length) {
      if (!click(view, labels[step])) throw new Error('Missing control');
      setStep(step + 1);
    }
    return view;
  }
  return render(<Driver />);
}

describe.each(['en', 'zh'] as const)('quota lifecycle UI in %s', (locale) => {
  it('keeps actions off ordinary cards and mismatched workspaces, and allows global policy management', async () => {
    await i18n.changeLanguage(locale);
    const copy = resources[locale].billing.quota.write;
    const props = { grants: [grant], policies: [policy], grantPolicyChoice: scope };
    const readOnly = render(<QuotaSection {...props} />);
    const other = render(<QuotaSection {...props} isAdmin workspaceId="workspace-b" />);
    const global = render(<QuotaSection {...props} isAdmin canManagePolicies />);
    expect(readOnly).not.toContain(copy.removeGrant);
    expect(readOnly).not.toContain(copy.deletePolicy);
    expect(readOnly).not.toContain(copy.editPolicy);
    expect(other).not.toContain(copy.removeGrant);
    expect(global).toContain(copy.workspaceMissing);
    expect(global).toContain(copy.editPolicy);
    expect(global).toContain(copy.deletePolicy);
    expect(global).toContain(copy.removeGrant);
    expect(global).not.toContain(copy.confirmRemove);
    expect(global).not.toContain(copy.confirmDelete);
  });

  it('warns about the last grant on removal without trying to count workspace grants', async () => {
    await i18n.changeLanguage(locale);
    const copy = resources[locale].billing.quota.write;
    const warning = locale === 'en'
      ? 'If this is the last grant, workspace grant limits no longer apply. Individual route limits still apply.'
      : '如果这是最后一条发放记录，工作区的配额策略将不再生效。各条转发规则自身的限制仍然有效。';
    expect(drive('grant', [copy.removeGrant])).toContain(warning);
    expect(drive('grant', [copy.removeGrant, copy.cancel])).not.toContain(warning);
    expect(drive('grant', [copy.reset])).not.toContain(warning);
    expect(drive('policy', [copy.deletePolicy])).not.toContain(warning);
    expect(api.GET).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it('shows the exact grant or policy on first click and writes nothing on cancel', async () => {
    await i18n.changeLanguage(locale);
    const copy = resources[locale].billing.quota.write;
    const confirmGrant = drive('grant', [copy.removeGrant]);
    const confirmPolicy = drive('policy', [copy.deletePolicy]);
    expect(confirmGrant).toContain(copy.confirmRemove);
    expect(confirmGrant).toContain(grant.workspace_id);
    expect(confirmGrant).toContain(grant.id);
    expect(confirmPolicy).toContain(copy.confirmDelete);
    expect(confirmPolicy).toContain(policy.id);
    expect(confirmPolicy).toContain(policy.name.trim());
    expect(drive('grant', [copy.removeGrant, copy.cancel])).not.toContain(copy.confirmRemove);
    expect(drive('policy', [copy.deletePolicy, copy.cancel])).not.toContain(copy.confirmDelete);
    const edit = drive('policy', [copy.editPolicy]);
    expect(edit).toContain(copy.sharedPolicy);
    expect(edit).toContain(copy.savePolicy);
    expect(api.GET).not.toHaveBeenCalled();
    expect(api.PATCH).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });
});

// Exercise a live list refresh between the first and second clicks. Check
// both the containing React key and the action's own snapshot guard.
function refreshAfterClick(next: QuotaGrantResponse, nextScope: GrantPolicyChoice, label: string) {
  const keys: (string | null)[] = [];
  function Driver() {
    const [clicked, advance] = useState(false);
    const row = clicked ? next : grant;
    const choice = clicked ? nextScope : scope;
    const section = QuotaSection({ grants: [row], policies: [], isAdmin: true, grantPolicyChoice: choice });
    if (!section) throw new Error('Missing quota section');
    const card = Children.toArray(section.props.children).find((node) =>
      isValidElement<{ actions: ReactElement }>(node) && node.props.actions);
    if (!isValidElement<{ actions: ReactElement }>(card)) throw new Error('Missing grant actions');
    keys.push(card.props.actions.key);
    const view = GrantActions({ grant: row, scope: choice });
    if (!clicked) {
      if (!click(view, label)) throw new Error('Missing first click');
      advance(true);
    }
    return view;
  }
  const html = render(<Driver />);
  expect(keys).toHaveLength(2);
  return { html, remount: keys[0] !== keys[1] };
}

describe('pending grant confirmations', () => {
  const copy = enBilling.quota.write;
  it.each([
    { id: 'new-grant' }, { workspace_id: 'new-workspace' }, { policy_id: 'new-policy' }, { total_bytes: 2 },
    { expires_at: '2026-12-13T00:00:00Z' }, { reset_at: '2026-12-01T00:00:00Z' }, { external_ref: 'another' },
  ])('retires both confirmation actions after a protected field refresh %j', async (change) => {
    const next = { ...grant, ...change };
    for (const label of [copy.removeGrant, copy.reset]) {
      const { html, remount } = refreshAfterClick(next, scope, label);
      expect(remount).toBe(true);
      expect(html).not.toContain(copy.confirmRemove);
      expect(html).not.toContain(copy.resetConfirm);
      expect(html).toContain(copy.removeGrant);
    }
    expect(api.GET).not.toHaveBeenCalled();
    api.GET.mockResolvedValueOnce(ok(next));
    await expect(removeGrant(grant, current)).rejects.toBeInstanceOf(QuotaChangedError);
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it('retires an old operator and keeps reset distinct from removal after cancellation', () => {
    const other = refreshAfterClick(grant, { ...scope, key: 'admin-b' }, copy.removeGrant);
    expect(other.remount).toBe(true);
    expect(other.html).not.toContain(copy.confirmRemove);
    const reset = drive('grant', [copy.removeGrant, copy.cancel, copy.reset]);
    expect(reset).toContain(copy.resetConfirm);
    expect(reset).not.toContain(copy.confirmRemove);
    const remove = drive('grant', [copy.reset, copy.cancel, copy.removeGrant]);
    expect(remove).toContain(copy.confirmRemove);
    expect(remove).not.toContain(copy.resetConfirm);
    expect(api.GET).not.toHaveBeenCalled();
    expect(api.DELETE).not.toHaveBeenCalled();
  });

  it('keeps the same immutable target when only the metered usage changes', async () => {
    const newer = { ...grant, used_bytes: grant.used_bytes + 1 };
    const refreshed = refreshAfterClick(newer, scope, copy.removeGrant);
    expect(refreshed.remount).toBe(false);
    expect(refreshed.html).toContain(copy.confirmRemove);
    api.GET.mockResolvedValueOnce(ok(newer));
    api.DELETE.mockResolvedValueOnce(deleted());
    await removeGrant(grant, current);
    expect(api.DELETE.mock.calls).toEqual([[grantPath]]);
  });
});

it.each(['en', 'zh'] as const)('offers supported quota modes in %s', async locale => {
  await i18n.changeLanguage(locale);
  const { billing: { quota }, routes } = resources[locale];
  const editor = render(<QuotaPolicyForm scope={scope} policy={policy} />);
  const summary = render(<PolicySummary policy={policy} />);
  expect(editor).toContain(quota.ruleBandwidth);
  expect(editor).toContain(routes.cutoff.graceful_drain);
  expect(editor).not.toContain('value="throttle"');
  expect(summary).toContain(routes.cutoff.hard_cut);
});
