import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createInstance } from 'i18next';
import { Children, isValidElement, useState, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import bulk from '../../../locales/en/bulk.json';
import limits from '../../../locales/en/limits.json';
import paths from '../../../locales/en/paths.json';
import routes from '../../../locales/en/routes.json';
import { BatchCreate } from '../BatchCreate';
import { PathPicker, pathPatch, type PathInventory, type PathSelection } from '../paths';
import { catalogScope } from '../paths/catalog';
import { nodeLeg } from '../paths/inventory';
import { batchCreateRoutes, type NodeGroupResponse, type NodeResponse } from '../routesApi';
import { BatchReceipt } from './BatchReceipt';
import { receiptFor } from './model';

vi.mock('../../../api/client', () => ({ isApiClientError: () => false }));
vi.mock('../routesApi', () => ({ batchCreateRoutes: vi.fn() }));

const i18n = createInstance();
beforeAll(async () => { await i18n.init({ lng: 'en', resources: { en: { bulk, limits, paths, routes } } }); });
beforeEach(() => {
  vi.stubGlobal('localStorage', { getItem: () => null });
  vi.mocked(batchCreateRoutes).mockReset().mockImplementation(() => new Promise(() => {}));
});
afterEach(() => vi.unstubAllGlobals());

const id = (n: number) => '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
const node = (n: number): NodeResponse => ({
  id: id(n), name: 'Node ' + n, status: 'online', origin: 'local', billing_timezone: 'UTC',
  tunnel_endpoint: { addr: 'node' + n + '.example', port: 8443,
      tunnel_listens: [{ scheme: 'wss', addr: 'node' + n + '.example', port: 9443 }] },
});
const group = (n: number, role: string): NodeGroupResponse => ({
  id: id(n), name: role + n, role, billing_direction: 'both', multiplier_mode: 'ingress_only',
  multiplier_bps: 10000, overhead_factor_bps: 10000, allow_private_targets: false,
});
const [entry, relay, exit, alternate] = [1, 2, 3, 4].map(node);
const inventory: PathInventory = {
  userId: id(42), nodes: [entry, relay, exit, alternate],
  groups: [group(100, 'ingress'), group(101, 'relay'), group(102, 'egress'), group(103, 'hybrid')],
  members: [[100, 1], [101, 2], [102, 3], [102, 4]].map(([g, n]) => ({ group_id: id(g), node_id: id(n) })),
};
const workspaceId = id(31);
const selected: PathSelection = {
  scope: catalogScope(inventory.userId, workspaceId)!,
  path: { name: 'Tokyo', group: id(100), pin: entry.id, legs: [nodeLeg(relay), nodeLeg(exit, 'wss')] },
  exit: nodeLeg(alternate, 'wss'),
};

type Control = ReactElement<{
  children?: ReactNode;
  id?: string;
  disabled?: boolean;
  onSelect?: Parameters<typeof PathPicker>[0]['onSelect'];
  onChange?: (event: { target: { value: string } } | string) => void;
  onClick?: () => void;
}>;

function controls(children: ReactNode): Control[] {
  return Children.toArray(children).flatMap(child => isValidElement<Control['props']>(child)
    ? [child, ...controls(child.props.children)] : []);
}

type Action = (fields: Control[]) => void;

function choose(next: PathSelection | null): Action {
  return fields => {
    const apply = fields.find(field => field.type === PathPicker)?.props.onSelect;
    if (!apply) throw new Error('Missing tunnel picker');
    apply(next, next ? pathPatch(next) : { hops: [], link_mode: 'direct' });
  };
}
function change(id: string, value: string): Action {
  return fields => {
    const apply = fields.find(field => field.props.id === id && field.props.onChange)?.props.onChange;
    if (!apply) throw new Error('Missing ' + id);
    apply(id === 'batch-rate' ? value : { target: { value } });
  };
}

const submit: Action = fields => {
  const button = fields.find(field => field.type === 'button' && field.props.children === routes.batch.submit);
  if (!button?.props.onClick || button.props.disabled) throw new Error('Missing submit button');
  button.props.onClick();
  button.props.onClick();
};
const targets = change('batch-paste', 'a.example:80\n[2001:db8::1]:8443');

function render(...actions: Action[]) {
  function Driver() {
    const [step, advance] = useState(0);
    const view = BatchCreate({ inventory, workspaceId, groups: inventory.groups, onClose: vi.fn(), onDone: vi.fn() });
    if (step < actions.length) {
      actions[step](controls(view));
      advance(step + 1);
    }
    return view;
  }
  return renderToStaticMarkup(<QueryClientProvider client={new QueryClient()}>
    <I18nextProvider i18n={i18n}><Driver /></I18nextProvider>
  </QueryClientProvider>);
}

describe('common rule settings', () => {
  it('submits one atomic request with the chosen pin, exit and speed for every automatic port', () => {
    const html = render(targets, choose(selected), change('batch-rate', '12500000'), change('batch-mode', 'atomic'), submit);
    expect(html).not.toContain('id="batch-ingress"');
    expect(html).toContain('id="rule-exit"');
    expect(html).toContain('12.5 Mbps');
    expect(batchCreateRoutes).toHaveBeenCalledOnce();
    const { items, mode } = vi.mocked(batchCreateRoutes).mock.calls[0][0];
    expect(mode).toBe('atomic');
    expect(items).toHaveLength(2);
    for (const item of items) {
      expect(item).toMatchObject({
        workspace_id: workspaceId, ingress_group_id: id(100), pinned_ingress_node_id: entry.id, protocol: 'tcp',
        matcher_type: 'port', matcher_value: '', listen_port_start: 0, listen_port_end: 0,
        rate_limit: { default_rate_bps: 12500000 },
        hops: [{ hop_index: 0, node_id: relay.id }, { hop_index: 1, node_id: alternate.id, scheme: 'wss', endpoint: 'node4.example:9443' }],
      });
    }
    expect(items.map(i => i.targets[0].host)).toEqual(['a.example', '2001:db8::1']);
    expect(selected.path.legs.at(-1)?.nodeId).toBe(exit.id);
  });

  it('restores direct group and removes both pin and hops without dropping the rate', () => {
    render(change('batch-ingress', id(103)), choose(selected), change('batch-rate', '5000000'), targets, choose(null), submit);
    expect(batchCreateRoutes).toHaveBeenCalledOnce();
    const { items } = vi.mocked(batchCreateRoutes).mock.calls[0][0];
    for (const item of items) {
      expect(item).toMatchObject({ ingress_group_id: id(103), hops: [], rate_limit: { default_rate_bps: 5000000 } });
      expect(item).not.toHaveProperty('pinned_ingress_node_id');
    }
  });

  it('blocks invalid custom speeds and unavailable exits instead of dropping them', () => {
    expect(render(targets, choose(selected), change('batch-rate', ''), submit)).toContain(limits.invalidSpeed);
    const stale = { ...selected, exit: nodeLeg(node(99)) };
    expect(render(targets, choose(stale), submit)).toContain(paths.errors.exit);
    expect(render(targets, choose(selected), choose(null), submit)).toContain(routes.validation.chooseGroup);
    expect(batchCreateRoutes).not.toHaveBeenCalled();
  });
});

describe('batch receipts', () => {
  const drafts = [
    { key: 0, host: 'a.example', port: '443', remark: 'first' },
    { key: 1, host: '2001:db8::1', port: '123', remark: 'second' },
  ];
  const mode = 'best_effort';
  const success = { index: 0, ok: true, route_id: id(124) };
  const failure = { index: 1, ok: false };
  it('keeps only explicitly failed drafts, with enough context to correct them', () => {
    const receipt = receiptFor(mode, drafts, { mode, results: [success, failure] })!;
    expect(receipt.failed).toEqual([drafts[1]]);
    expect(receipt.created).toBe(1);
    const html = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}><BatchReceipt receipt={receipt} drafts={drafts} /></I18nextProvider>,
    );
    expect(html).toContain('a.example:443');
    expect(html).toContain('[2001:db8::1]:123');
    expect(html).toContain(bulk.correction);
  });
  it('never enables retry for reordered, incomplete, contradictory or mismatched results', () => {
    for (const results of [[failure, success], [failure], [success, { ...failure, route_id: id(125) }], [success, success]]) {
      expect(receiptFor(mode, drafts, { mode, results })).toBeNull();
    }
    expect(receiptFor(mode, drafts, { mode: 'atomic', results: [success, failure] })).toBeNull();
  });
});
