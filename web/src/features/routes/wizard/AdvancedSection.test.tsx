import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { beforeAll, expect, it } from 'vitest';
import routes from '../../../locales/en/routes.json';
import { emptyRouteForm, type RouteFormState } from '../routeForm';
import { AdvancedSection } from './AdvancedSection';

const i18n = createInstance();
beforeAll(async () => { await i18n.init({ lng: 'en', resources: { en: { routes } } }); });

function render(patch: Partial<RouteFormState>, errors: Record<string, string> = {}) {
  const form = { ...emptyRouteForm(), ...patch };
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <AdvancedSection form={form} errors={errors} onPatch={() => {}} />
    </I18nextProvider>,
  );
}

it('keeps the advanced group collapsed for default settings and common speed changes', () => {
  expect(render({ default_rate_bps: '12500000' })).toMatch(/^<details class="rt-fold rt-advanced">/);
});

it('shows existing advanced options and reveals advanced validation errors', () => {
  for (const value of [{ guard_block_port_25: true }, { rate_max_conns: '6' },
    { traffic_limit_bytes: '1500' }, { listen_ip_override: '192.0.2.1' }]) {
    expect(render(value)).toMatch(/^<details class="rt-fold rt-advanced" open=/);
  }
  expect(render({}, { trusted_proxies_text: 'required' })).toMatch(/^<details class="rt-fold rt-advanced" open=/);
});

it('requires an explicit selection for an unsupported version instead of displaying off', () => {
  const html = render({ inbound_proxy_protocol: 'unexpected', outbound_proxy_protocol: 'auto' } as unknown as RouteFormState);
  expect(html.split(routes.fields.chooseProxyVersion)).toHaveLength(3);
  expect(html).not.toContain('value="unexpected"');
});
