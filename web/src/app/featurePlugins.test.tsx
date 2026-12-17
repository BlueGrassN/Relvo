import { createInstance } from 'i18next';
import { renderToReadableStream, renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { MemoryRouter, useRoutes } from 'react-router';
import { expect, it, vi } from 'vitest';
import common from '../locales/zh/common.json';
import { FEATURE_PLUGINS } from './featurePlugins';
import { dedupePluginsById, mergePlugins, type RelvoPlugin } from './plugins';
import { RouteBoundary } from './RouteBoundary';

const loaded = vi.hoisted(() => vi.fn());
vi.mock('../features/status/StatusPage', () => {
  loaded('status');
  return { StatusPage: () => <h1>Service status</h1> };
});
vi.mock('../features/nodes/NodesPage', () => {
  loaded('nodes');
  return { NodesPage: () => <h1>Nodes</h1> };
});

function Pages({ plugins }: { plugins: RelvoPlugin[] }) {
  const { routes } = mergePlugins(dedupePluginsById([...FEATURE_PLUGINS, ...plugins]));
  return useRoutes(routes);
}

it('loads only a matched default page and keeps host replacements synchronous', async () => {
  const i18n = createInstance();
  await i18n.init({ lng: 'zh', resources: { zh: { common } } });
  const view = (path: string, plugins: RelvoPlugin[] = []) => (
    <I18nextProvider i18n={i18n}>
      <MemoryRouter basename="/fixture" initialEntries={['/fixture' + path]}>
        <RouteBoundary><Pages plugins={plugins} /></RouteBoundary>
      </MemoryRouter>
    </I18nextProvider>
  );

  const host = { id: 'nodes', routes: [{ path: '/nodes', element: <h1>Host nodes</h1> }] };
  expect(renderToStaticMarkup(view('/nodes', [host]))).toContain('Host nodes');
  expect(loaded).not.toHaveBeenCalled();

  const loading = renderToStaticMarkup(view('/status'));
  expect(loading).toContain('role="status"');
  expect(loading).toContain(common.app.loading);
  expect(loading).toContain('alt="Relvo"');
  const stream = await renderToReadableStream(view('/status'));
  await stream.allReady;
  expect(await new Response(stream).text()).toContain('<h1>Service status</h1>');
  expect(loaded.mock.calls).toEqual([['status']]);
});
