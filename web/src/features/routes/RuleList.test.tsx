import { Children, isValidElement, useState, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createInstance } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import { describe, expect, it, vi } from 'vitest';
import { RuleList } from './RuleList';
import { RuleTraffic } from './RuleDisplay';
import { buildCreatePayload, emptyRouteForm } from './routeForm';
import type { RouteFilters, RouteResponse } from './routesApi';
import routes from '../../locales/en/routes.json';
import common from '../../locales/en/common.json';
import labels from '../../locales/en/console.json';
import limits from '../../locales/en/limits.json';

vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/components/shared/HopChainBadge', () => vi.importActual('../../components/shared/HopChainBadge'));

const instance = createInstance();
await instance.init({ lng: 'en', resources: { en: { routes, common, limits, console: labels } } });

function row(id: string, protocol: RouteResponse['protocol'], state: RouteResponse['lifecycle_state']): RouteResponse {
  return {
    ...buildCreatePayload(emptyRouteForm()), id, remark: id, lifecycle_state: state,
    protocol, traffic_used_bytes: 8, traffic_limit_bytes: 10,
  };
}
const rows = [row('open-web', 'tcp', 'active'), row('open-media', 'udp', 'active'), row('old-web', 'tcp', 'suspended')];

type Control = ReactElement<{
  children?: ReactNode;
  onChange?: (e: { target: { value: string } }) => void;
  onClick?: () => void;
  disabled?: boolean;
}>;

function controls(tree: ReactNode): Control[] {
  return Children.toArray(tree).flatMap((child) =>
    isValidElement<Control['props']>(child) ? [child, ...controls(child.props.children)] : []);
}

function replay(protocol: string, state: string, toggles = 0, rules = rows) {
  const captured: ReadonlySet<string>[] = [];
  function Driver() {
    const [step, next] = useState(0);
    const [selection, change] = useState<ReadonlySet<string>>(() => new Set(['other-page', 'old-web']));
    const [filters, onFilter] = useState<RouteFilters>({});
    const page = rules.filter(r => (!filters.protocol || filters.protocol === r.protocol)
      && (!filters.lifecycle_state || filters.lifecycle_state === r.lifecycle_state));
    const view = RuleList({
      rows: page, filters, onFilter, groups: [], nodes: [], selection,
      select: (ids) => { captured.push(ids); change(ids); },
      onEdit: vi.fn(), onOpen: vi.fn(), onCopy: vi.fn(), search: '', onSearch: vi.fn(),
      loading: false, retry: vi.fn(),
      pagination: { page: 2, total: 28, perPage: 25, onPageChange: vi.fn(), onPerPageChange: vi.fn() },
    });
    const elements = controls(view);
    if (step < 2) {
      const input = elements.filter((node) => node.type === 'select')[step];
      input.props.onChange?.({ target: { value: step === 0 ? protocol : state } });
      next(step + 1);
    } else if (step < 2 + toggles) {
      const button = elements.find((node) => node.type === 'button');
      if (button?.props.disabled || !button?.props.onClick) throw new Error('Selection unavailable');
      button.props.onClick();
      next(step + 1);
    }
    return view;
  }
  const html = renderToStaticMarkup(<I18nextProvider i18n={instance}><Driver /></I18nextProvider>);
  return { html, captured };
}

describe('controlled server rule filters', () => {
  it('narrows visible rows and keeps the full server pagination count', () => {
    const { html } = replay('tcp', 'active');
    expect(html).toContain('open-web');
    expect(html).not.toMatch(/old-web|open-media/);
    expect(html).toContain('Showing 1 of 28 matching rules');
    expect(html).toContain('Page 2 of 2, 28 rows');
    expect(html).toContain('aria-valuenow="80"');
  });

  it('only selects or deselects visible rules, including when another page has selections', () => {
    const { captured } = replay('tcp', 'active', 2);
    expect(captured).toEqual([
      new Set(['other-page', 'old-web', 'open-web']),
      new Set(['other-page', 'old-web']),
    ]);
  });

  it('excludes a withheld path from page selection without losing prior pages', () => {
    const restricted = { ...row('restricted', 'tcp', 'suspended'), hops: [], targets: [] };
    const { captured, html } = replay('', '', 1, [rows[0], restricted]);
    expect(captured).toEqual([new Set(['other-page', 'old-web', 'open-web'])]);
    expect(html).toContain(labels.withheld);
    expect(html).toContain('>' + labels.direct + '<');
    expect(html.match(/type="checkbox" disabled=""/g)).toHaveLength(1);
  });

  it('labels an empty filtered page separately from a workspace with no rules', () => {
    const { html } = replay('udp', 'suspended');
    expect(html).toContain(routes.list.noPageMatch);
    expect(html).not.toContain(routes.list.empty);
  });
});

describe('admin forwarding details', () => {
  function summary(address?: string, exit = 'London', withheld = false) {
    const rule = row('web', 'tcp', 'active');
    rule.pinned_ingress_node_id = 'entry';
    rule.listen_port_start = rule.listen_port_end = 443;
    rule.targets = [{ host: '2001:db8::1', port: 8443, weight: 1, dns_policy: 'prefer_v4', allow_private_lan: false }];
    rule.hops = [{ node_id: 'exit', endpoint: 'internal.example:8080', scheme: 'tls', hop_index: 0, origin: 'local',
      server_name: '', pinned_spki_sha256: '', via_endpoint: '' }];
    rule.rate_limit.default_rate_bps = 100_000_000;
    if (withheld) { rule.targets = []; rule.hops = []; }
    return renderToStaticMarkup(<I18nextProvider i18n={instance}><RuleList
      filters={{}} onFilter={vi.fn()} rows={[rule]} groups={[]} nodes={[
        { id: 'entry', name: 'Tokyo', status: 'online', billing_timezone: 'UTC', public_addrs: address ? [address] : [] },
        { id: 'exit', name: exit, status: 'online', billing_timezone: 'UTC' },
      ]}
      reuse={new Map([[rule.id, { reuseRoute: rule }]])} onReuse={vi.fn()}
      onEdit={vi.fn()} onOpen={vi.fn()} onCopy={vi.fn()} select={vi.fn()} selection={new Set()}
      search="" onSearch={vi.fn()} loading={false} retry={vi.fn()}
      pagination={{ page: 1, total: 1, perPage: 25, onPageChange: vi.fn(), onPerPageChange: vi.fn() }}
    /></I18nextProvider>);
  }

  it('shows a managed path even if a stale reuse draft is still present', () => {
    const html = summary('entry.example', 'London', true);
    expect(html).toContain(labels.withheld);
    expect(html).not.toContain('>' + labels.direct + '<');
    expect(html).not.toContain(labels.reuse);
    expect(html).not.toContain('aria-label="' + routes.actions.edit + '"');
    expect(html).toContain(routes.actions.viewDetail);
  });

  it('pairs named nodes with the actual service address and exact rule rate', () => {
    const html = summary('entry.example');
    expect(html).toContain('Tokyo');
    expect(html).toContain('London');
    expect(html).toContain('[2001:db8::1]:8443');
    expect(html).not.toContain('internal.example');
    expect(html).toContain('100 Mbps');
    expect(html).toContain(labels.reuse);
    expect(html).toContain('entry.example:443');
    expect(html).toContain(routes.actions.copyAddress);
  });

  it('keeps the port intact and avoids doubling the exit label on named exits', () => {
    const html = summary('edge.example.test', 'London Exit');
    expect(html).toContain('edge.example.test<wbr/><span>:443</span>');
    expect(html).toContain('London Exit');
    expect(html).not.toContain('>Exit </span>');
    expect(summary()).toContain('>Exit </span>');
    expect(summary('2001:db8::8')).toContain('[2001:db8::8]<wbr/><span>:443</span>');
  });

  it('shows the configured port but omits copy when the ingress host is unknown', () => {
    const html = summary();
    expect(html).toContain('>443</code>');
    expect(html).not.toContain(routes.actions.copyAddress);
    expect(replay('tcp', 'active').html).not.toContain(labels.reuse);
  });
});

it('displays zero traffic allowance as exhausted', () => {
  const rule = { ...row('empty', 'tcp', 'quota_exceeded'), traffic_used_bytes: 0, traffic_limit_bytes: 0 };
  const html = renderToStaticMarkup(<I18nextProvider i18n={instance}><RuleTraffic rule={rule} /></I18nextProvider>);
  expect(html).toContain(routes.traffic.exhausted);
  expect(html).not.toContain(routes.traffic.unlimited);
  expect(html).toContain('aria-valuenow="100"');
});
