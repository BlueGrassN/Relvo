import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { useState } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { click, change, controls, patchDraft, type Action } from './wizard/testActions';
import enBilling from '../../locales/en/billing.json';
import en from '../../locales/en/routes.json';
import zhBilling from '../../locales/zh/billing.json';
import zh from '../../locales/zh/routes.json';
import enLimits from '../../locales/en/limits.json';
import zhLimits from '../../locales/zh/limits.json';
import enPaths from '../../locales/en/paths.json';
import zhPaths from '../../locales/zh/paths.json';
import { PathPicker, pathPatch, type PathSelection } from './paths';
import { catalogScope } from './paths/catalog';
import { nodeLeg } from './paths/inventory';
import { RouteWizard, type RouteWizardProps } from './RouteWizard';
import { buildCreatePayload, emptyRouteForm, emptyTarget, routeFormFromResponse, type RouteFormState } from './routeForm';
import {
  createRoute, previewCreateRoute, previewUpdateRoute, updateRoute, type NodeGroupResponse, type RouteResponse,
} from './routesApi';
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('../../api/client', () => ({ isApiClientError: (e: unknown) => !!e && typeof e === 'object' && 'code' in e }));
vi.mock('./routesApi', () => ({
  createRoute: vi.fn(), updateRoute: vi.fn(), previewCreateRoute: vi.fn(), previewUpdateRoute: vi.fn(),
}));

const workspaceId = '11111111-1111-4111-8111-111111111111';
const freeGroup: NodeGroupResponse = {
  id: '22222222-2222-4222-8222-222222222222', name: 'Sample', role: 'ingress', billing_direction: 'both',
  multiplier_mode: 'ingress_only', multiplier_bps: 0, overhead_factor_bps: 10000, allow_private_targets: false,
};
const standardGroup = { ...freeGroup, id: '33333333-3333-4333-8333-333333333333', multiplier_bps: 10000 };
const targets = [{ ...emptyTarget(), host: 'target.example', port: '8443' }];
const saved: RouteResponse = {
  ...buildCreatePayload({ ...emptyRouteForm(workspaceId), targets }),
  id: 'synthetic-route', lifecycle_state: 'active', traffic_used_bytes: 0,
};
const onSaved = vi.fn();
const resources = {
  zh: { routes: zh, billing: zhBilling, limits: zhLimits, paths: zhPaths },
  en: { routes: en, billing: enBilling, limits: enLimits, paths: enPaths },
};
const i18n = createInstance();

afterEach(() => vi.unstubAllGlobals());
beforeEach(async () => {
  vi.stubGlobal('localStorage', { getItem: () => null });
  if (!i18n.isInitialized) await i18n.init({ lng: 'zh', resources });
  await i18n.changeLanguage('zh');
  vi.mocked(createRoute).mockReset().mockResolvedValue(saved);
  vi.mocked(updateRoute).mockReset().mockResolvedValue(saved);
  vi.mocked(previewCreateRoute).mockReset();
  vi.mocked(previewUpdateRoute).mockReset();
  onSaved.mockClear();
});

// Replay one JSX handler per render, then render fields and alerts through SSR.
function render(overrides: Partial<RouteWizardProps>, ...actions: Action[]) {
  const props: RouteWizardProps = {
    variant: 'admin', groups: [freeGroup, standardGroup], nodes: [], workspaceId, startGroupId: standardGroup.id, onClose: vi.fn(), onSaved,
    slots: [() => null], ...overrides,
  };
  function Driver() {
    const [index, advance] = useState(0);
    const view = RouteWizard(props);
    if (index < actions.length) {
      actions[index](controls(view));
      advance(index + 1);
    }
    return view;
  }
  return renderToStaticMarkup(<QueryClientProvider client={new QueryClient()}>
    <I18nextProvider i18n={i18n}><Driver /></I18nextProvider>
  </QueryClientProvider>);
}

function expectFieldError(html: string, id: string, message: string) {
  const field = html.match(/<p\b[^>]*>[^<]*<\/p>/g)?.find((p) => p.includes(`id="${id}-error"`));
  expect(field).toContain('role="alert"');
  expect(field).toContain(`>${message}</p>`);
}

function expectNoSave() {
  expect(createRoute).not.toHaveBeenCalled();
  expect(updateRoute).not.toHaveBeenCalled();
  expect(onSaved).not.toHaveBeenCalled();
}

describe('optional route check', () => {
  it.each(['admin', 'portal'] as const)('checks a %s draft without reserving ports or confirming a free rule', variant => {
    const check = click(zh.check.action);
    const props = { variant, startGroupId: freeGroup.id };
    expectFieldError(render(props, check), 'target-0-port', zh.validation.port);
    expect(previewCreateRoute).not.toHaveBeenCalled();
    const html = render(props, patchDraft({ targets }), check);
    expect(html).not.toContain('role="alertdialog"');
    expect(html).toContain(zh.check.pending);
    expect(previewCreateRoute).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      ingress_group_id: freeGroup.id, targets: saved.targets, listen_port_start: 0,
    }));
    expectNoSave();
  });

  it('checks only the edit patch and the original revision', () => {
    render({ initial: { ...saved, config_revision: 'v1' } }, change('wiz-remark', 'edited'), click(zh.check.action));
    expect(previewUpdateRoute).toHaveBeenCalledExactlyOnceWith(saved.id, { remark: 'edited', expected_config_revision: 'v1' });
    expectNoSave();
  });

  it('shows a localized rejection for this draft only', () => {
    vi.mocked(previewCreateRoute).mockImplementation(() => {
      throw { code: 'CONFLICT', params: { requested_ports: '1' }, requestId: 'request-1' };
    });
    const check = [patchDraft({ targets }), click(zh.check.action)];
    expect(render({}, ...check)).toContain(zh.errors.NO_FREE_PORT + ' (request-1)');
    expect(render({}, ...check, change('wiz-remark', 'edited'))).not.toContain(zh.errors.NO_FREE_PORT);
    expectNoSave();
  });
});

describe('single-page rule editor', () => {
  it.each([
    ['admin', 'zh'], ['admin', 'en'], ['portal', 'en'], ['portal', 'zh'],
  ] as const)('%s: validates ingress and destination together (%s)', async (variant, locale) => {
    await i18n.changeLanguage(locale);
    const { wizard, validation } = resources[locale].routes;
    const first = render({ variant });
    expect(first).toContain('id="wiz-ingress"');
    expect(first).toContain('id="target-0-host"');
    expect(first).not.toContain('class="rt-steps"');
    expect(first).not.toContain('role="alert"');
    const submit = click(wizard.submit);
    const blocked = render({ variant }, change('wiz-matcher-type', 'tls_sni'), submit);
    expectFieldError(blocked, 'wiz-matcher-value', validation.required);
    expectFieldError(blocked, 'target-0-host', validation.host);
    expectFieldError(blocked, 'target-0-port', validation.port);
    expect(blocked).not.toContain('role="alertdialog"');
    expectNoSave();

    render({ variant }, patchDraft({ targets }), submit);
    expect(createRoute).toHaveBeenCalledTimes(1);
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({
      ingress_group_id: standardGroup.id, protocol: 'tcp', listen_port_start: 0, hops: [], targets: saved.targets,
    }));
  });

  it.each([
    ['wiz-workspace', { workspace_id: '' }, zh.validation.uuid],
    ['wiz-ingress', { ingress_group_id: 'bad' }, zh.validation.uuid],
    ['wiz-pinned', { pinned_ingress_node_id: 'bad' }, zh.validation.uuid],
    ['wiz-sort', { sort_order: '1.2' }, zh.validation.integer],
    ['wiz-port-start', { port_mode: 'custom', listen_port_start: '0', listen_port_end: '1' }, zh.validation.portRange],
    ['wiz-port-end', { port_mode: 'custom', listen_port_start: '1', listen_port_end: '257' }, zh.validation.portSpan],
  ] as const)('shows %s errors without losing the destination', (id, patch, message) => {
    const html = render({}, patchDraft(patch), click(zh.wizard.submit));
    expectFieldError(html, id, message);
    expect(html).toContain('id="target-0-host"');
    expectNoSave();
  });

  it('validates reverse rules when editing as an administrator', () => {
    const props = { variant: 'admin' as const, initial: { ...saved, direction: 'reverse' as const } };
    const blocked = render(props, click(zh.wizard.save));
    expect(blocked).toContain('value="reverse" selected=""');
    expectFieldError(blocked, 'wiz-direction', zh.validation.forwardOnly);
    expectNoSave();
    render(props, change('wiz-direction', 'forward'), click(zh.wizard.save));
    expect(updateRoute).toHaveBeenCalledWith(saved.id, expect.objectContaining({ direction: 'forward' }));
  });

  it.each(['udp', 'tcp_udp'] as const)('lets an admin choose either cutoff mode for %s', protocol => {
    const initial = {
      ...saved, protocol, cutoff_mode_override: 'hard_cut' as const,
      targets: [{ ...saved.targets[0], host: '192.0.2.1' }],
    };
    const html = render({ initial });
    expect(html).toContain('<option value="hard_cut" selected="">');
    expect(html).toContain('<option value="graceful_drain">');
    expect(html).toContain(zh.fields.hardCutHint);
    render({ initial }, patchDraft({ cutoff_mode_override: 'graceful_drain' }), click(zh.wizard.save));
    expect(updateRoute).toHaveBeenCalledWith(initial.id, { cutoff_mode_override: 'graceful_drain' });
  });

  it('limits the quota cutoff editor to the two supported modes', () => {
    const current = render({ initial: saved });
    expect(current).toContain('value="hard_cut"');
    expect(current).toContain('value="graceful_drain"');
    expect(current).not.toContain('value="throttle"');
    expect(current).not.toContain('id="throttle-up"');
  });

  it('warns on the first TCP limit, including effective per-direction overrides', () => {
    const preview = (initial: RouteResponse, changes: Partial<RouteFormState>) =>
      render({ initial }, patchDraft(changes));
    expect(preview(saved, { default_rate_bps: '1000000' })).toContain(zh.fields.rateReconnect);
    const capped = { ...saved, bandwidth_down_bps: 1_000_000 };
    expect(preview(capped, { bandwidth_up_bps: '500000' })).not.toContain(zh.fields.rateReconnect);
    const uncapped = { ...saved, rate_limit: { ...saved.rate_limit, default_rate_bps: 1000000 }, bandwidth_up_bps: 0, bandwidth_down_bps: 0 };
    expect(preview(uncapped, { default_rate_bps: '250000' })).not.toContain(zh.fields.rateReconnect);
    expect(preview(uncapped, { bandwidth_down_bps: '500000' })).toContain(zh.fields.rateReconnect);
    expect(preview({ ...saved, protocol: 'udp' }, { bandwidth_down_bps: '500000' })).not.toContain(zh.fields.rateReconnect);
  });

  it('does not open an edit or a reusable direct draft when the path was withheld', () => {
    const rule: RouteResponse = { ...saved, management: 'unavailable', lifecycle_state: 'suspended', targets: [], hops: [] };
    for (const props of [{ initial: rule }, { reuseRoute: rule }]) {
      const html = render(props);
      expect(html).toContain(zh.management.unavailable);
      expect(html).not.toContain('wiz-remark');
    }
    expect(createRoute).not.toHaveBeenCalled();
    expect(updateRoute).not.toHaveBeenCalled();
    for (const management of ['managed', 'released'] as const) {
      expect(render({ initial: { ...saved, management } })).toContain(zh.management[management]);
    }
  });

  it('keeps per-direction rates on reuse, including an explicit unlimited override', () => {
    const reuseRoute = { ...saved, ingress_group_id: standardGroup.id, bandwidth_up_bps: 2_000_000, bandwidth_down_bps: 0 };
    const props = { reuseRoute };
    const actions = [patchDraft({ targets })];
    expect(render(props, ...actions)).toContain('↑ 2 Mbps · ↓ ' + zhLimits.unlimited);
    render(props, ...actions, click(zh.wizard.submit));
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({ bandwidth_up_bps: 2_000_000, bandwidth_down_bps: 0 }));
  });

  it('keeps the target draft while correcting advanced fields', async () => {
    const draft = [
      patchDraft({ targets }),
      change('wiz-sort', 'x'), click(zh.wizard.submit),
    ];
    expectFieldError(render({}, ...draft), 'wiz-sort', zh.validation.integer);
    const fixed = [...draft, change('wiz-sort', '7')];
    expect(render({}, ...fixed)).toContain('value="target.example"');
    expectNoSave();

    render({}, ...fixed, click(zh.wizard.submit));
    expect(createRoute).toHaveBeenCalledTimes(1);
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({
      workspace_id: workspaceId, sort_order: 7, targets: saved.targets,
    }));
    expect(updateRoute).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved));
  });

  it('validates ingress even after a slot changes the group', () => {
    const invalid = [patchDraft({ ingress_group_id: 'bad', targets }), click(zh.wizard.submit)];
    const html = render({}, ...invalid);
    expectFieldError(html, 'wiz-ingress', zh.validation.uuid);
    expect(html).toContain('id="target-0-host"');
    const blank = render({}, ...invalid, change('wiz-ingress', ''), click(zh.wizard.submit));
    expectFieldError(blank, 'wiz-ingress', zh.validation.chooseGroup);
    expectNoSave();
    const fixed = render({}, ...invalid, change('wiz-ingress', standardGroup.id), click(zh.wizard.submit));
    expect(fixed).toContain('id="target-0-host"');
    expect(fixed).not.toContain('role="alert"');
    expect(createRoute).toHaveBeenCalledTimes(1);
  });

  it.each(['admin', 'portal'] as const)('requires ingress or a pinned member on a new %s rule', (variant) => {
    const props = { variant, startGroupId: '' };
    expectFieldError(render(props, click(zh.wizard.submit)), 'wiz-ingress', zh.validation.chooseGroup);
    const pinned = render(props, change('wiz-pinned', workspaceId), click(zh.wizard.submit));
    expect(pinned).toContain('id="target-0-host"');
    expect(pinned).not.toContain(zh.validation.chooseGroup);
    expectNoSave();
  });

  it('requires a valid target and explicit confirmation for a free portal rule', async () => {
    const portal = { variant: 'portal' } as const;
    const start = [change('wiz-ingress', freeGroup.id)];
    const missing = render(portal, ...start, click(zh.wizard.submit));
    expectFieldError(missing, 'target-0-host', zh.validation.host);
    expect(missing).not.toContain('role="alertdialog"');
    const ready = [...start, patchDraft({ targets }), click(zh.wizard.submit)];
    expect(render(portal, ...ready)).toContain('role="alertdialog"');
    expectNoSave();

    render(portal, ...ready, click(zh.confirmFree.confirm));
    expect(createRoute).toHaveBeenCalledTimes(1);
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({ ingress_group_id: freeGroup.id }));
    expect(updateRoute).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved));
  });

  it('only submits the remark and opening revision for a remark edit', async () => {
    const draft = [change('wiz-remark', 'updated')];
    const edit = { initial: { ...saved, config_revision: 'v1', bandwidth_up_bps: 2000,
      tags: ['alpha,beta'], matcher_value: '12000', listen_port_start: 12000, listen_port_end: 12000 } };
    expect(render(edit, ...draft)).toContain('value="target.example"');
    expectNoSave();

    render(edit, ...draft, () => {
      // Simulate a list refresh before saving the already-open draft.
      edit.initial.config_revision = 'v2';
      edit.initial.bandwidth_up_bps = 5000;
    }, click(zh.wizard.save));
    expect(updateRoute).toHaveBeenCalledTimes(1);
    expect(updateRoute).toHaveBeenCalledWith(saved.id, { remark: 'updated', expected_config_revision: 'v1' });
    expect(createRoute).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved));
  });
  it.each(['edit', 'create'] as const)('shows invalid overrides and blocks %s before sending', mode => {
    const initial = mode === 'edit' ? saved : undefined;
    const html = render({ initial }, patchDraft({ targets,
      max_concurrent_conns_override: 'ten', max_concurrent_per_ip_override: '2147483648' }),
      click(initial ? zh.wizard.save : zh.wizard.submit));
    expectFieldError(html, 'override-max-conns', zh.validation.overrideRange);
    expectFieldError(html, 'override-max-src', zh.validation.overrideRange);
    expectNoSave();
  });

  it.each(['untouched', 'restored', 'cleared'] as const)('preserves expiry unless explicitly cleared (%s)', async (mode) => {
    const initial: RouteResponse = {
      ...saved, expires_at: '2026-11-01T06:30:47.123456Z',
      lifecycle_state: mode === 'untouched' ? 'expired_suspended' : 'active',
    };
    const original = routeFormFromResponse(initial).expires_at;
    expect(original).not.toBe('');
    const actions = [change('wiz-remark', 'updated')];
    if (mode === 'restored') actions.push(
      patchDraft({ expires_at: '2040-01-15T12:42' }),
      patchDraft({ expires_at: original }),
    );
    if (mode === 'cleared') actions.push(patchDraft({ expires_at: '' }));

    render({ initial }, ...actions, click(zh.wizard.save));
    expect(updateRoute).toHaveBeenCalledTimes(1);
    expect(updateRoute).toHaveBeenCalledWith(initial.id, expect.objectContaining({ remark: 'updated' }));
    const update = vi.mocked(updateRoute).mock.calls[0][1];
    if (mode === 'cleared') expect(update.expires_at).toBeNull();
    else expect(update).not.toHaveProperty('expires_at');
    expect(createRoute).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved));
  });

  it.each(['edit', 'create'] as const)('still serializes an explicitly entered expiry on %s', async (mode) => {
    const initial = mode === 'edit' ? { ...saved, expires_at: '2026-11-01T06:30:47.123456Z' } : undefined;
    const entered = '2040-01-15T12:42';
    render({ initial }, patchDraft({ targets, expires_at: entered }),
      click(initial ? zh.wizard.save : zh.wizard.submit));
    const payload = expect.objectContaining({ expires_at: new Date(entered).toISOString() });
    if (initial) {
      expect(updateRoute).toHaveBeenCalledTimes(1);
      expect(updateRoute).toHaveBeenCalledWith(initial.id, payload);
      expect(createRoute).not.toHaveBeenCalled();
    } else {
      expect(createRoute).toHaveBeenCalledTimes(1);
      expect(createRoute).toHaveBeenCalledWith(payload);
      expect(updateRoute).not.toHaveBeenCalled();
    }
    await vi.waitFor(() => expect(onSaved).toHaveBeenCalledWith(saved));
  });
});

describe('operator forwarding flow', () => {
  const userId = '44444444-4444-4444-8444-444444444444';
  const egress = { ...standardGroup, id: '55555555-5555-4555-8555-555555555555', role: 'egress', name: 'Edge' };
  const [entry, exit, other] = ['Osaka', 'London', 'Madrid'].map((name, i) => ({
    name, id: '77777777-7777-4777-8777-77777777777' + i, origin: 'local' as const,
    status: 'online', billing_timezone: 'UTC', tunnel_endpoint: { addr: 'tunnel-' + i + '.example', port: 8443,
      tunnel_listens: [{ scheme: 'wss', addr: 'tunnel-' + i + '.example', port: 9443 }] },
  }));
  const nodes = [entry, exit, other];
  const inventory = {
    userId, nodes, groups: [standardGroup, egress],
    groupMembers: nodes.map(n => ({ group_id: n === entry ? standardGroup.id : egress.id, node_id: n.id })),
  };
  const selected: PathSelection = {
    scope: catalogScope(userId, workspaceId)!,
    path: { name: 'Managed', group: standardGroup.id, pin: entry.id, legs: [nodeLeg(exit)] },
  };
  const tunnel: RouteResponse = {
    ...saved, ...buildCreatePayload({ ...emptyRouteForm(workspaceId), ...pathPatch(selected), targets }),
    remark: 'Source rule', listen_port_start: 1234, listen_port_end: 1234, tags: ['old'],
    rate_limit: { default_rate_bps: 25000000, burst_bytes: 300000, max_conns: 30 },
  };
  const choose = (path: PathSelection): Action => controls => {
    const select = controls.find(control => control.type === PathPicker)?.props.onSelect;
    if (!select) throw new Error('Missing path picker');
    select(path, pathPatch(path));
  };
  const submit = click(zh.wizard.submit);

  it.each([
    [true, '24', zh.validation.blockedPort], [true, '65535', zh.validation.targetOverflow],
    [false, '25', zh.validation.blockedPort], [false, '65535', zh.validation.targetOverflow],
  ] as const)('locates mapped target port errors in the compact=%s editor for %s', (compact, port, message) => {
    const props = { ...inventory, startPath: compact ? selected : undefined };
    const actions = [patchDraft({ port_mode: 'custom', listen_port_start: '12345', listen_port_end: '12346',
      targets: [{ ...targets[0], port }] }), submit];
    const html = render(props, ...actions);
    expectFieldError(html, 'target-0-port', message);
    expect(html).toMatch(/id="target-0-port"[^>]*aria-invalid="true"/);
    expect(render(props, ...actions, patchDraft({ targets }))).not.toContain('id="target-0-port-error"');
    expectNoSave();
  });

  it('marks the incompatible outbound option on a reverse UDP tunnel', () => {
    const initial = { ...tunnel, direction: 'reverse' as const, protocol: 'udp' as const, outbound_proxy_protocol: 'v1' as const };
    const html = render({ ...inventory, initial }, click(zh.wizard.save));
    expectFieldError(html, 'adv-outbound-pp', zh.validation.udpOutboundV2);
    expect(html).not.toContain(zh.validation.udpTunnel);
    expectNoSave();
  });

  it('marks the incompatible inbound and trusted proxy fields in a compact UDP tunnel', () => {
    const html = render({ ...inventory, startPath: selected }, patchDraft({ targets, protocol: 'udp',
      inbound_proxy_protocol: 'v1', trusted_proxies_text: '192.0.2.1/75' }), submit);
    expectFieldError(html, 'adv-inbound-pp', zh.validation.udpProxyV2);
    expectFieldError(html, 'adv-trusted-proxies', zh.validation.cidrList);
    expectNoSave();
  });

  it('starts direct and unlimited and keeps admin controls out of the portal', () => {
    const direct = render(inventory);
    expect(direct).toContain(zhPaths.sameExit);
    expect(direct).toContain('id="wiz-ingress"');
    const details = render(inventory);
    expect(details).toContain(zhLimits.default);
    expect(details).not.toContain('id="wiz-link"');
    expect(details).not.toContain('id="hop-0-node"');
    const portal = { ...inventory, variant: 'portal' as const, startPath: selected, reuseRoute: tunnel };
    expect(render(portal)).not.toContain(zhPaths.choose);
    expect(render(portal)).not.toContain('id="rate-speed"');
    expectNoSave();
  });

  it('applies a managed path, uses the selected exit and keeps it in the preview', () => {
    const chooseExit = choose({ ...selected, exit: nodeLeg(other, 'wss') });
    const first = render(inventory, chooseExit);
    expect(first).toContain('id="rule-exit"');
    expect(first).toContain('id="wiz-entry"');
    expect(first).toContain('id="target-0-host"');
    expect(first).not.toContain('class="rt-steps"');
    const draft = [chooseExit, patchDraft({ targets, default_rate_bps: '10000008' })];
    const details = render(inventory, ...draft);
    expect(details).not.toContain('id="wiz-link"');
    expect(details).toContain('Madrid');
    expect(details).toContain('target.example:8443');
    expect(details).toContain('10.000008 Mbps');
    render(inventory, ...draft, submit);
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({
      pinned_ingress_node_id: entry.id, hops: [expect.objectContaining({ node_id: other.id, scheme: 'wss', endpoint: expect.stringMatching(/:9443$/) })],
      rate_limit: expect.objectContaining({ default_rate_bps: 10000008 }),
    }));
  });

  it('rechecks path scope, settings, pin and plugin changes before submitting', () => {
    const props = { ...inventory, startPath: selected };
    expect(render(props, patchDraft({ protocol: 'tcp_udp' }), submit)).toContain(zhPaths.errors.mode);
    expect(render(props, change('wiz-workspace', userId), submit)).toContain(zhPaths.errors.scope);
    expect(render({ ...props, pinOutsideGroup: () => true }, submit)).toContain(zh.validation.pinNotInGroup);
    expect(render(props, patchDraft({ targets, hops: [] }), submit)).toContain(zhPaths.errors.modified);
    expectNoSave();
  });

  it.each(['tcp', 'udp'] as const)('copies a validated %s path and speed to a blank, auto-allocated rule', protocol => {
    const props = { ...inventory, startPath: selected, reuseRoute: { ...tunnel, protocol } };
    const details = render(props);
    expect(details).toContain('25 Mbps');
    expect(details).not.toContain('target.example');
    render(props, patchDraft({ targets }), submit);
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({
      protocol, remark: '', tags: [], hops: tunnel.hops, listen_port_start: 0, listen_port_end: 0,
      rate_limit: { default_rate_bps: 25000000, max_conns: 0, burst_bytes: 0 },
    }));
  });

  it('reuses a direct UDP rule without copying its extra settings', () => {
    const source = { ...tunnel, protocol: 'udp' as const, hops: [] };
    const props = { ...inventory, reuseRoute: source };
    expect(render(props, patchDraft({ targets }), submit)).toContain(zh.validation.udpIp);
    expectNoSave();
    render(props, patchDraft({ targets: [{ ...targets[0], host: '192.0.2.10' }] }), submit);
    expect(createRoute).toHaveBeenCalledWith(expect.objectContaining({
      protocol: 'udp', hops: [], ingress_group_id: standardGroup.id, pinned_ingress_node_id: entry.id,
      remark: '', listen_port_start: 0, rate_limit: { default_rate_bps: 25000000, max_conns: 0, burst_bytes: 0 },
    }));
  });

  it('does submit the changed exit when editing a managed rule', () => {
    render({ ...inventory, initial: tunnel }, choose({ ...selected, exit: nodeLeg(other) }), click(zh.wizard.save));
    expect(vi.mocked(updateRoute).mock.calls[0][1].hops).toEqual([expect.objectContaining({ node_id: other.id })]);
  });

  it('never converts an unavailable, mismatched or protected tunnel copy to a direct rule', () => {
    const props = { ...inventory, reuseRoute: tunnel };
    expect(render(props)).toContain(zh.wizard.unavailable);
    expect(render({ ...props, workspaceId: userId, startPath: selected })).toContain(zh.wizard.unavailable);
    expect(render({ ...props, startPath: { ...selected, exit: nodeLeg(other) } })).toContain(zh.wizard.unavailable);
    const restricted = { ...tunnel, hops: [{ ...tunnel.hops[0], proof: 'hidden' }] };
    expect(render({ ...props, reuseRoute: restricted, startPath: selected })).toContain(zh.wizard.unavailable);
    expectNoSave();
  });

  it.each([{ origin: 'peer' as const }, { grant_id: 'managed' }, { proof: 'managed' }])('shows a read-only notice for managed paths %j', extra => {
    expect(render({ ...inventory, initial: { ...tunnel, hops: [{ ...tunnel.hops[0], ...extra }] } })).toContain(zh.wizard.managed);
    expectNoSave();
  });
  it.each([false, true])('omits unchanged hop arrays on an edit (protected %s)', protectedHop => {
    const initial = protectedHop ? { ...tunnel, hops: [{ ...tunnel.hops[0], pinned_spki_sha256: 'a'.repeat(64) }] } : tunnel;
    const props = { ...inventory, initial };
    if (!protectedHop) expect(render(props)).toContain('id="rule-exit"');
    render(props, patchDraft({ default_rate_bps: '0' }), click(zh.wizard.save));
    const patch = vi.mocked(updateRoute).mock.calls[0][1];
    expect(patch).not.toHaveProperty('hops');
    expect(patch.rate_limit).toEqual({ ...tunnel.rate_limit, default_rate_bps: 0 });
  });
});
