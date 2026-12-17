import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import en from '../../locales/en/settings.json';
import zh from '../../locales/zh/settings.json';
import type { BucketType, RouteRollupRow } from './aggregate';
import { StudioTrend, type StudioTrendProps } from './StudioTrend';

const asOf = Date.parse('2026-05-03T10:20:00Z');
const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

function row(bucket: BucketType, ago: number, down: number, up: number, route = 'a'): RouteRollupRow {
  const step = { minute, hour, day }[bucket];
  return {
    route_id: route, bucket_type: bucket,
    bucket_start: new Date(Math.floor((asOf - ago) / step) * step).toISOString(),
    raw_out_bytes: down, raw_in_bytes: up,
    wire_bytes: 123, billed_bytes: 456,
  };
}

async function renderChart(lng: 'zh' | 'en', props: Partial<StudioTrendProps>) {
  const i18n = createInstance();
  await i18n.init({ lng, resources: { en: { settings: en }, zh: { settings: zh } } });
  return renderToStaticMarkup(
    <MemoryRouter basename="/panel" initialEntries={['/panel/dashboard']}>
      <I18nextProvider i18n={i18n}>
        <StudioTrend bucket="minute" routeRows={[]} asOf={asOf} points={[]} admin loading={false} error={false}
          onBucketChange={() => {}} onRetry={() => {}} {...props} />
      </I18nextProvider>
    </MemoryRouter>,
  );
}

describe('Studio traffic trends', () => {
  it('sums routes per minute, averages across observed minutes and ignores foreign buckets', async () => {
    const html = await renderChart('zh', { routeRows: [
      row('minute', minute, 45_000_000, 12_000_000),
      row('minute', 2 * minute, 15_000_000, 3_000_000),
      row('minute', minute, 15_000_000, 0, 'b'),
      row('minute', 31 * minute, 1_000_000, 2_000_000),
      row('hour', 0, 1e12, 1e12),
      row('minute', -minute, 1e12, 1e12),
    ] });
    expect(html).toContain('10:00 UTC 下行 5.0 Mbps 上行 1.0 Mbps');
    expect(html).toContain('aria-valuemax="48"');
    expect(html).toContain('stroke="var(--berry)"');
    expect(html).toContain('stroke="#38cfc6"');
    expect(html.match(/<linearGradient /g)).toHaveLength(2);
    expect(html.match(/<path /g)).toHaveLength(4);
    expect(html).not.toContain('NaN');
  });

  it('shows rolling daily totals for seven days and gaps between isolated observations', async () => {
    const html = await renderChart('en', { bucket: 'hour', routeRows: [
      row('hour', 0, 2e9, 1e9), row('hour', 23 * hour, 3e9, 1e9), row('hour', 72 * hour, 1e9, 3e9),
    ] });
    expect(html).toContain('5/3 UTC Download 5 GB Upload 2 GB');
    expect(html).toContain('aria-valuemax="6"');
    expect(html).toContain('aria-pressed="true">7d');
    expect(html).not.toContain('fill="url(');
    expect(html.match(/h0/g)).toHaveLength(4);
  });

  it('leaves headroom above measured peaks and bounds the curve at zero', async () => {
    const html = await renderChart('en', { routeRows: [
      row('minute', minute, 145_800_000, 0), row('minute', 31 * minute, 0, 0),
      row('minute', 61 * minute, 0, 0), row('minute', 91 * minute, 145_800_000, 0),
    ] });
    expect(html).toContain('Download 19.44 Mbps');
    expect(html).toContain('class="st-gridline" aria-hidden="true"><span>24</span>');
    const stroke = html.match(/<path d="([^"]+)" fill="none" stroke=/)?.[1];
    expect(stroke).toBeDefined();
    const coordinates = stroke!.match(/-?[\d.]+/g)!.map(Number);
    const levels = coordinates.filter((_, i) => i % 2);
    expect(levels).toEqual([19, 32.5, 86.5, 100, 100, 100, 100, 86.5, 32.5, 19].map(value => expect.closeTo(value)));
  });

  it('counts measured zeros and excludes days outside the 30-day window', async () => {
    const html = await renderChart('en', { bucket: 'day', routeRows: [
      row('day', 0, 0, 0), row('day', 30 * day, 1e9, 1e9),
    ], footnote: 'Partial rollups' });
    expect(html).toContain('Download 0 B Upload 0 B');
    expect(html).toContain('aria-valuemax="29"');
    expect(html).toContain('Partial rollups');
    expect(html).not.toContain(en.dashboard.chart.empty);
  });

  it('keeps enrollment and error actions separate when there are no samples', async () => {
    const html = await renderChart('zh', { setup: 'node' });
    expect(html).toContain(zh.dashboard.chart.empty);
    expect(html).toContain('href="/panel/nodes"');
    expect(html).not.toContain('role="slider"');
    const error = await renderChart('en', { setup: 'route', loading: true, error: true });
    expect(error).toContain(en.dashboard.states.retry);
    expect(error).not.toContain('href="/panel/routes');
    const loading = await renderChart('en', { loading: true });
    expect(loading).toContain(en.dashboard.states.loading);
    expect(loading).not.toContain(en.dashboard.chart.empty);
  });
});
