import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { expect, it, vi } from 'vitest';
import { apiRequest } from '../../../api/request';
import en from '../../../locales/en/routes.json';
import zh from '../../../locales/zh/routes.json';
import { buildCreatePayload, emptyRouteForm } from '../routeForm';
import { previewCreateRoute, previewUpdateRoute, type RoutePreviewResponse } from '../routesApi';
import { RouteCheckResult } from './RouteCheckResult';

vi.mock('../../../api/request', () => ({ apiRequest: vi.fn() }));
vi.mock('../../../api/client', () => ({ isApiClientError: () => false }));

const result: RoutePreviewResponse = {
  hop_count: 2, max_hops: 6, affected_node_count: 2, affected_node_ids: ['node-a', 'node-b'],
  listen_port_start: 20001, listen_port_end: 20004,
};
const nodes = [{ id: 'node-a', name: 'Node A', status: 'online', billing_timezone: 'UTC' }];

it.each(['en', 'zh'] as const)('shows the server placement and authorized node details in %s', async lng => {
  const i18n = createInstance();
  const { check } = lng === 'zh' ? zh : en;
  await i18n.init({ lng, resources: { en: { routes: en }, zh: { routes: zh } } });
  const Impact = () => <p>Preview extension</p>;
  const render = (admin: boolean, data = result) => renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><RouteCheckResult data={data} admin={admin} nodes={nodes} Impact={Impact} /></I18nextProvider>,
  );
  const admin = render(true);
  for (const label of [check.passed, check.notice, check.hops, check.nodes, check.ports, check.list]) {
    expect(admin).toContain(label);
  }
  expect(admin).toContain('2 / 6');
  expect(admin).toContain('20001–20004');
  expect(admin).toContain('Node A');
  expect(admin).toContain('Preview extension');
  expect(render(false)).not.toContain('Preview extension');
  expect(admin).toContain('node-b');
  for (const html of [
    render(false, { ...result, listen_port_end: 20001 }),
    render(true, { ...result, listen_port_end: 20001, affected_node_ids: undefined }),
  ]) {
    expect(html).toContain('>20001</dd>');
    expect(html).toContain('>2</dd>');
    expect(html).not.toContain(check.list);
    expect(html).not.toMatch(/Node A|node-[ab]/);
  }
});

it('uses dedicated POST checks for both new and edited rules', async () => {
  vi.mocked(apiRequest).mockResolvedValue(result);
  const create = buildCreatePayload(emptyRouteForm('workspace-a'));
  const edit = { expected_config_revision: 'v3', remark: 'Updated' };
  expect(await previewCreateRoute(create)).toEqual(result);
  expect(await previewUpdateRoute('rule-a', edit)).toEqual(result);
  expect(vi.mocked(apiRequest).mock.calls).toEqual([
    ['POST', '/api/v1/routes/preview', { body: create }],
    ['POST', '/api/v1/routes/rule-a/preview', { body: edit }],
  ]);
});
