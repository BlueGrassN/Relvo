import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import en from '../../locales/en/settings.json';
import zh from '../../locales/zh/settings.json';
import { TrafficChart, type TrafficChartProps } from './TrafficChart';

async function renderChart(lng: 'zh' | 'en', props: Partial<TrafficChartProps> = {}) {
  const i18n = createInstance();
  await i18n.init({ lng, resources: { en: { settings: en }, zh: { settings: zh } } });
  return renderToStaticMarkup(
    <MemoryRouter basename="/panel" initialEntries={['/panel/dashboard']}>
      <I18nextProvider i18n={i18n}>
        <TrafficChart bucket="day" points={[]} loading={false} error={false} admin
          onRetry={() => {}} onBucketChange={() => {}} {...props} />
      </I18nextProvider>
    </MemoryRouter>,
  );
}

describe('traffic chart', () => {
  it.each(['en', 'zh'] as const)('localizes time ranges and maintains the console base path in %s', async (lng) => {
    const { chart } = (lng === 'en' ? en : zh).dashboard;
    const html = await renderChart(lng, { setup: 'node' });
    for (const label of [chart.empty, chart.bucketMinute, chart.bucketHour, chart.bucketDay]) expect(html).toContain(label);
    expect(html).toContain('href="/panel/nodes"');
    expect(html).not.toContain('recharts');
    expect(await renderChart(lng, { admin: false, setup: 'route' })).toContain('href="/panel/portal"');
  });

  it('presents retry on failure without suggesting onboarding', async () => {
    const html = await renderChart('en', { error: true, setup: 'route', loading: true });
    expect(html).toContain(en.dashboard.states.retry);
    expect(html).not.toContain(en.dashboard.chart.empty);
    expect(html).not.toContain('href="/panel/routes"');
  });

  it('shows measured zeros and suppresses unavailable tracks', async () => {
    const sample = { bucket: '2026-06-30T00:00:00Z', billed: 0, wire: 0, forwardRx: 2, forwardTx: 5, nicCounted: 0 };
    const admin = await renderChart('en', { points: [sample] });
    const portal = await renderChart('en', { points: [sample], admin: false });
    const minute = await renderChart('en', { points: [sample], bucket: 'minute' });
    for (const html of [admin, portal, minute]) {
      expect(html).toContain(en.dashboard.chart.billed);
      expect(html).toContain(en.dashboard.chart.wire);
      expect(html).not.toContain(en.dashboard.chart.empty);
    }
    expect(admin).toContain(en.dashboard.chart.nicCounted);
    expect(portal).not.toContain(en.dashboard.chart.nicCounted);
    expect(minute).toContain(en.dashboard.chart.nicCounted);
    expect(minute).toContain(en.dashboard.chart.forwardRx);
    expect(minute).toContain(en.dashboard.chart.forwardTx);
    expect(portal).not.toContain(en.dashboard.chart.forwardRx);
  });
});
