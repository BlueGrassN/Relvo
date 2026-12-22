import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { beforeAll, expect, it } from 'vitest';
import routes from '../../locales/en/routes.json';
import { emptyHop, emptyRouteForm } from './routeForm';
import { HopsEditor } from './RouteEditors';

const i18n = createInstance();
beforeAll(async () => { await i18n.init({ lng: 'en', resources: { en: { routes } } }); });

it('offers only certificate-based manual hops and enrolled nodes', () => {
  const form = emptyRouteForm();
  form.hops = [emptyHop()];
  const id = '11111111-1111-4111-8111-111111111111';
  const local = { id, name: 'Enrolled', origin: 'local' as const, status: 'online' as const,
    billing_timezone: 'UTC', ed25519_pubkey: 'a'.repeat(64) };
  const html = renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <HopsEditor form={form} nodes={[local, { ...local, id: id.replace(/^1/, '2'), name: 'Pending', ed25519_pubkey: '' }]}
        errors={{}} onPatch={() => {}} />
    </I18nextProvider>,
  );
  expect(html).toContain('value="tls" selected=""');
  expect(html).toContain('value="wss"');
  expect(html).toContain('value="cdn_wss"');
  expect(html).not.toMatch(/value="raw"|hop-0-cred|Pending/);
  expect(html).toContain(local.name);
  expect(html).toContain(routes.hops.viaEndpointHint);
  expect(html).toContain(routes.hops.serverNameHint);
});
