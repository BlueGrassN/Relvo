import { createInstance } from 'i18next';
import type { ComponentProps } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import en from '../../locales/en/settings.json';
import zh from '../../locales/zh/settings.json';
import { StudioRanking } from './StudioRanking';

type Props = ComponentProps<typeof StudioRanking>;
const node = (name: string) => ({ name, id: name, status: 'online' });
const row = (node_id: string, nic_rx_bytes: number, nic_tx_bytes = 0, hour = 0) => ({
  node_id, bucket_type: 'hour' as const, bucket_start: new Date(hour * 3600000).toISOString(),
  nic_rx_bytes, nic_tx_bytes, counted_quota_bytes: 7,
});

async function render(props: Partial<Props>, lng = 'zh') {
  const i18n = createInstance();
  await i18n.init({ lng, resources: { en: { settings: en }, zh: { settings: zh } } });
  return renderToStaticMarkup(<MemoryRouter>
    <I18nextProvider i18n={i18n}>
      <StudioRanking nodes={[]} rows={[]} pending={false} error={false} {...props} />
    </I18nextProvider>
  </MemoryRouter>);
}

describe('Studio node ranking', () => {
  it('combines both directions for each node, excludes unknown nodes and shows five relative bars', async () => {
    const names = ['east', 'west', 'north', 'south', 'spare', 'last'];
    const html = await render({
      nodes: names.map(node),
      rows: [row('east', 25), row('west', 16, 24), row('west', 10, 0, 1), row('south', 9), row('north', 6),
        row('last', 1), row('spare', 5), row('unknown', 200)],
    });
    expect(Array.from(html.matchAll(/<b>(.*?)<\/b>/g), m => m[1])).toEqual(['west', 'east', 'south', 'north', 'spare']);
    expect(html).toContain('width:100%');
    expect(html).toContain('width:50%');
    expect(html).not.toContain('unknown');
  });

  it('keeps measured zeros distinct from failed or missing reports', async () => {
    const html = await render({
      nodes: [node('measured'), node('missing'), node('invalid')],
      rows: [row('measured', 0), row('invalid', NaN)], partial: true,
    });
    expect(html).toContain('width:0%');
    expect(html).toContain('0 <small>B</small>');
    expect(html).toContain('仅统计已加载的节点流量');
    expect(html).not.toMatch(/NaN|missing|invalid/);
  });

  it('uses badge initials when location data is missing, without guessing flags from names', async () => {
    const html = await render({ nodes: [{ ...node('paris'), provider: 'Example' }], rows: [row('paris', 5000)] });
    expect(html).toContain('>P</span>');
    expect(html).toContain('>Example</small>');
    expect(html).not.toContain('<img');
  });

  it('uses supplied region metadata and the decimal unit shown by the studio design', async () => {
    const props = {
      nodes: [{ ...node('node-1'), country_code: 'HK', city: '香港', city_en: 'Hong Kong', display_name: 'HKG-Edge-01' }],
      rows: [row('node-1', 500e9, 342e9)],
    };
    const html = await render(props);
    expect(html).toContain('<b>香港</b>');
    expect(html).toContain('<small>HKG-Edge-01</small>');
    expect(html).toContain('<img');
    expect(html).toContain('842 <small>GB</small>');
    expect(await render(props, 'en')).toContain('<b>Hong Kong</b>');
  });

  it('distinguishes no nodes, no reports, loading, and failure with retained query data', async () => {
    const nodes = [node('previous')];
    const rows = [row('previous', 20)];
    expect(await render({})).toContain(zh.dashboard.cards.noNodes);
    expect(await render({ nodes })).toContain(zh.dashboard.chart.empty);
    expect(await render({ nodes, rows, pending: true })).toContain(zh.dashboard.states.loading);
    const failed = await render({ nodes, rows, error: true }, 'en');
    expect(failed).toContain(en.dashboard.states.error);
    expect(failed).not.toContain('previous');
  });
});
