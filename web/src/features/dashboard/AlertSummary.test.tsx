import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import en from '../../locales/en/settings.json';
import zh from '../../locales/zh/settings.json';
import { AlertSummary } from './AlertSummary';
import type { RouteRow } from './dashboardApi';

async function render(lng: 'zh' | 'en', route: Partial<RouteRow> = {}, admin = true) {
  const i18n = createInstance();
  await i18n.init({ lng, resources: { en: { settings: en }, zh: { settings: zh } } });
  const row = { id: 'demo', remark: 'Gateway', lifecycle_state: 'active',
    traffic_used_bytes: 800, traffic_limit_bytes: 1000, ...route };
  return renderToStaticMarkup(
    <MemoryRouter basename="/panel" initialEntries={['/panel/dashboard']}>
      <I18nextProvider i18n={i18n}>
        <AlertSummary state="ready" admin={admin} routes={[row]} nodes={[]} />
      </I18nextProvider>
    </MemoryRouter>,
  );
}

describe.each(['zh', 'en'] as const)('quota alerts in %s', (language) => {
  const labels = (language === 'zh' ? zh : en).dashboard.alerts;
  const reminder = language === 'zh' ? '仅面板提醒' : 'Dashboard reminder only';
  const explicit = language === 'zh' ? '告警阈值 80%' : 'alert at 80%';

  it('keeps default reminders separate from configured thresholds', async () => {
    expect(await render(language, { traffic_used_bytes: 799 })).toContain(labels.none);
    for (const traffic_alert_pct of [undefined, null]) {
      const html = await render(language, { traffic_alert_pct });
      expect(html).toContain('Gateway');
      expect(html).toContain(reminder);
      expect(html).toContain('80%');
      expect(html).not.toContain(explicit);
      expect(html).not.toContain('<details');
    }
  });

  it('honors an explicit threshold, including 80%, with no suggestion of confirmed delivery', async () => {
    const html = await render(language, { traffic_alert_pct: 80 });
    expect(html).toContain(explicit);
    expect(html).not.toContain(reminder);
    expect(html).toContain(labels.deliveryHint);
    expect(html).toContain('href="/panel/routes"');
    const higher = await render(language, { traffic_alert_pct: 95 }, false);
    expect(higher).toContain(labels.none);
    expect(higher).toContain('95%');
    expect(higher).not.toContain(reminder);
    expect(higher).toContain('href="/panel/portal"');
  });

  it.each([
    [29, 100, 29],
    [58, 100, 58],
    [80, 1001, 800],
    [3, 9_007_199_254_740_933, 270_215_977_642_227],
  ])('matches billing at %i%% of %i bytes', async (pct, limit, at) => {
    const route = { traffic_alert_pct: pct, traffic_limit_bytes: limit };
    const below = await render(language, { ...route, traffic_used_bytes: at - 1 });
    expect(below).toContain(labels.none);
    const html = await render(language, { ...route, traffic_used_bytes: at });
    expect(html).not.toContain(labels.none);
    expect(html).toContain(language === 'zh' ? `告警阈值 ${pct}%` : `alert at ${pct}%`);
    expect(html).not.toContain(reminder);
  });

  it('keeps an unconfigured reminder at the full local 80 percent', async () => {
    const route = { traffic_limit_bytes: 1001 };
    expect(await render(language, { ...route, traffic_used_bytes: 800 })).toContain(labels.none);
    expect(await render(language, { ...route, traffic_used_bytes: 801 })).toContain(reminder);
  });

  it('does not report a crossing from nonnegative usage for a zero-byte threshold', async () => {
    const route = { traffic_limit_bytes: 2, traffic_alert_pct: 25, traffic_used_bytes: 1 };
    expect(await render(language, route)).toContain(labels.none);
  });

  it('shows why a configured threshold alone cannot generate usage alerts', async () => {
    const html = await render(language, { traffic_alert_pct: 80, traffic_limit_bytes: null });
    expect(html).toContain(labels.none);
    expect(html).toContain(labels.noLimit);
    expect(html).not.toContain(explicit);
    expect(html).not.toContain(reminder);
  });

  it('prioritizes an actual quota cutoff over the local reminder', async () => {
    const html = await render(language, { lifecycle_state: 'quota_exceeded' });
    expect(html).toContain(labels.quotaExceeded);
    expect(html).not.toContain(reminder);
  });
});
