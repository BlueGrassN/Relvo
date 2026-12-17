import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import zh from '../../locales/zh/settings.json';
import type { RouteRollupRow } from './aggregate';
import { monthlyTransfer, StudioSummary } from './StudioSummary';

vi.mock('@/app/PanelEvents', () => ({
  usePanelEvents: () => ({ connected: false, subscribe: () => () => {} }),
}));

const asOf = Date.parse('2026-12-31T22:00:00Z');
const sample = (date: string, down: number, up: number): RouteRollupRow => ({
  route_id: 'a', bucket_type: 'day', bucket_start: date + 'T00:00:00Z',
  raw_in_bytes: up, raw_out_bytes: down, billed_bytes: 9999, wire_bytes: 9999,
});

describe('Studio network overview', () => {
  it('includes all 31 days of a UTC calendar month, ignoring other buckets and invalid counters', () => {
    expect(monthlyTransfer([
      sample('2026-11-30', 300, 300), sample('2026-12-01', 5, 9), sample('2026-12-31', 3, 1),
      { ...sample('2026-12-31', 30, 30), bucket_type: 'hour' },
      sample('2026-12-31', -1, 5), sample('2026-12-31', Infinity, 1), sample('2027-01-01', 100, 100),
    ], asOf)).toEqual({ down: 8, up: 10 });
  });
  it('distinguishes no report from a zero reading', () => {
    expect(monthlyTransfer([], asOf)).toBeNull();
    expect(monthlyTransfer([sample('2026-12-01', 0, 0)], asOf)).toEqual({ down: 0, up: 0 });
  });
  it('renders actual data without substituting example connections or traffic', async () => {
    const i18n = createInstance();
    await i18n.init({ lng: 'zh', resources: { zh: { settings: zh } } });
    const html = renderToStaticMarkup(<MemoryRouter><I18nextProvider i18n={i18n}>
      <StudioSummary rows={[sample('2026-12-15', 1e9, 5e8)]} asOf={asOf} traffic="ready" nodes={[]}
        nodeState="ready" active={4} routeState="ready" />
    </I18nextProvider></MemoryRouter>);
    expect(html).toContain('1.50 <small>GB</small>');
    expect(html).toContain('4 条转发规则运行中');
    expect(html).toContain('等待节点上报');
    expect(html).not.toMatch(/2,846|3\.59|NaN/);
  });
});
