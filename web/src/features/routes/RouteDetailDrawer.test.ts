import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider, QueryObserver } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({
  getRoute: vi.fn<(id: string) => Promise<RouteResponse>>(),
  getRouteStatus: vi.fn(),
  listRouteRollups: vi.fn(),
  adjustRouteTraffic: vi.fn(),
  deleteRoute: vi.fn(),
  extendRoute: vi.fn(),
  resumeRoute: vi.fn(),
  suspendRoute: vi.fn(),
}));

vi.mock('./routesApi', () => api);
vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, options?: { error?: string }) => options?.error ? `${key}: ${options.error}` : key,
    i18n: { language: 'en' },
  }),
}));
// Replace the app-only imports with manual fixtures in node-only Vitest.
vi.mock('@/lib/boot', () => ({
  getBootConfig: () => ({ secretBasePath: '', apiBasePath: '/api/v1' }),
}));
vi.mock('@/app/PanelEvents', () => ({ usePanelEvents: () => ({ subscribe: () => () => {} }) }));
vi.mock('@/components/shared/HopChainBadge', () => ({ HopChainBadge: () => null }));

import { ApiClientError } from '../../api/client';
import { recentRollupBounds, RouteDetailDrawer } from './RouteDetailDrawer';
import { routeDetailQueryOptions } from './routeDetailQuery';
import { buildCreatePayload, emptyRouteForm, emptyTarget, validateRouteForm } from './routeForm';
import type { PageResponse, RouteLifecycleState, RouteNodeStatusResponse, RouteResponse, TrafficRollupResponse } from './routesApi';

const ID = 'rule-1';

function row(id: string, lifecycle_state: RouteLifecycleState, remark: string): RouteResponse {
  const draft = emptyRouteForm('workspace-1');
  draft.remark = remark;
  return { ...buildCreatePayload(draft), id, lifecycle_state, traffic_used_bytes: 0 };
}

function drawer(client: QueryClient, routeId = ID): string {
  return renderToStaticMarkup(createElement(QueryClientProvider, {
    client,
    children: createElement(RouteDetailDrawer, { routeId, onClose: vi.fn(), onEdit: vi.fn() }),
  }));
}

function renderedTimes(markup: string) {
  // React SSR may preserve dateTime casing; compare the literal ISO value.
  return [...markup.matchAll(/<time(?=[\s>])[^>]*\sdatetime="([^"]+)"(?=[\s>])[^>]*>/gi)].map((match) => match[1]);
}

describe('route usage history', () => {
  it.each([
    ['minute', '2026-03-01T00:00:00.000Z', '2026-02-28T23:30:00.000Z', '2026-02-28T23:59:00.000Z'],
    ['hour', '2026-03-01T00:00:00.000Z', '2026-02-27T18:00:00.000Z', '2026-02-28T23:00:00.000Z'],
    ['day', '2026-03-01T00:00:00.000Z', '2026-01-30T00:00:00.000Z', '2026-02-28T00:00:00.000Z'],
    ['minute', '2026-03-08T03:01:59.999-04:00', '2026-03-08T06:31:00.000Z', '2026-03-08T07:00:00.000Z'],
  ] as const)('bounds 30 completed %s buckets from %s independently of local time', (bucket, click, from, to) => {
    expect(recentRollupBounds(bucket, Date.parse(click))).toEqual({ from, to });
  });

  it.each([['FORBIDDEN', 403], ['INTERNAL_ERROR', 500]] as const)(
    'keeps the default read but hides retained table rows after an active %s error',
    async (code, status) => {
      const client = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnMount: false } } });
      const key = ['routes', ID, 'rollups', 'hour'] as const;
      const page: PageResponse<TrafficRollupResponse> = {
        page: 1, per_page: 30, total: 1,
        items: [{
          route_id: ID, bucket_type: 'hour', bucket_start: '2026-02-28T23:00:00.000Z',
          raw_in_bytes: 713, raw_out_bytes: 829, wire_bytes: 941, billed_bytes: 0,
        }],
      };
      const failure = new ApiClientError({ code, status, message: 'raw usage failure fixture' });
      api.listRouteRollups.mockReset().mockRejectedValueOnce(failure);
      client.setQueryData(key, page);
      try {
        const initial = drawer(client);
        expect(initial).toContain('713 B');
        expect(initial).toContain('0 B');
        expect(initial).not.toContain('rollup.loadError');
        const queryFn = client.getQueryCache().find({ queryKey: key, exact: true })?.options.queryFn;
        if (typeof queryFn !== 'function') throw new Error('Missing default rollup read');
        await expect(client.fetchQuery({ queryKey: key, queryFn, staleTime: 0 })).rejects.toBe(failure);
        expect(api.listRouteRollups.mock.calls).toEqual([[ID, { bucket_type: 'hour', page: 1, per_page: 30 }]]);
        expect(client.getQueryData(key)).toEqual(page);
        const markup = drawer(client);
        expect(markup).toContain('role="alert"');
        expect(markup).toContain('rollup.loadError');
        expect(markup).not.toMatch(/713 B|829 B|941 B|rollup.recentEmpty|raw usage failure fixture/);
      } finally {
        client.clear();
      }
    },
  );
});

describe('live route detail drawer', () => {
  it.each(['suspended', 'suspended_extension'] as const)('keeps %s withheld paths out of edit and resume', (state) => {
    const client = new QueryClient();
    client.setQueryData(routeDetailQueryOptions(ID).queryKey, {
      ...row(ID, state, 'owned'), management: 'unavailable', hops: [], targets: [],
    });
    const markup = drawer(client);
    expect(markup).toContain('management.unavailable');
    expect(markup).toContain('lifecycle.' + state);
    expect(markup).not.toContain('actions.resume');
    expect(markup).not.toContain('actions.edit');
    expect(markup).not.toContain('drawer.diagnose');
    for (const action of ['delete', 'extend', 'adjustTraffic']) expect(markup).toContain('actions.' + action);
    client.clear();
  });

  it.each(['managed', 'released'] as const)('only offers deletion after release (%s)', (management) => {
    const client = new QueryClient();
    for (const hidden of [true, false]) {
      const rule = row(ID, 'active', 'controlled');
      client.setQueryData(routeDetailQueryOptions(ID).queryKey, {
        ...rule, management, targets: hidden ? [] : rule.targets,
      });
      const markup = drawer(client);
      expect(markup).toContain('management.' + management);
      for (const action of ['edit', 'resume', 'suspend', 'extend', 'adjustTraffic']) {
        expect(markup).not.toContain('actions.' + action);
      }
      expect(markup.includes('actions.delete')).toBe(management === 'released');
    }
    client.clear();
  });

  it('subscribes only while open and follows pause, resume and edit invalidations', async () => {
    const client = new QueryClient();
    const options = routeDetailQueryOptions(ID);
    const observer = new QueryObserver(client, options);
    const first = row(ID, 'active', 'original name');
    const paused = row(ID, 'suspended', 'original name');
    const edited = row(ID, 'active', 'renamed remotely');
    api.getRoute.mockReset().mockResolvedValueOnce(first).mockResolvedValueOnce(paused).mockResolvedValueOnce(edited);
    expect(api.getRoute).not.toHaveBeenCalled();

    const unsubscribe = observer.subscribe(() => {});
    try {
      await observer.refetch();
      expect(drawer(client)).toContain('actions.suspend');
      expect(drawer(client)).not.toContain('actions.resume');

      // The existing pause action and route/quota SSE use this same prefix.
      await client.invalidateQueries({ queryKey: ['routes'] });
      expect(drawer(client)).toContain('lifecycle.suspended');
      expect(drawer(client)).toContain('actions.resume');
      expect(drawer(client)).not.toContain('actions.suspend');

      // Polling per-node status must not re-fetch the overview.
      await client.invalidateQueries({ queryKey: ['routes', ID, 'status'] });
      expect(api.getRoute).toHaveBeenCalledTimes(2);

      await client.invalidateQueries({ queryKey: ['routes'] });
      expect(drawer(client)).toContain('renamed remotely');
      expect(drawer(client)).toContain('actions.suspend');
      expect(drawer(client)).not.toContain('actions.resume');
      expect(api.getRoute.mock.calls).toEqual([[ID], [ID], [ID]]);
    } finally {
      unsubscribe();
    }
    await client.invalidateQueries({ queryKey: ['routes'] });
    expect(api.getRoute).toHaveBeenCalledTimes(3);
    client.clear();
  });

  it('renders a failed refetch and retry without offering actions on stale data', async () => {
    const client = new QueryClient();
    const options = routeDetailQueryOptions(ID);
    client.setQueryData(options.queryKey, row(ID, 'active', 'outdated route'));
    const node: RouteNodeStatusResponse = {
      node_id: 'node-abcdefgh', route_id: ID, state: 'synced', applied_version: 2,
      updated_at: '2026-01-01T00:00:00Z', actual_listen_port: 12345,
    };
    client.setQueryData(['routes', ID, 'status'], [node]);
    const failure = new ApiClientError({
      code: 'NOT_FOUND', status: 404, requestId: 'test-request', message: 'raw error not shown',
    });
    api.getRoute.mockReset().mockRejectedValueOnce(failure);
    await expect(client.fetchQuery(options)).rejects.toBe(failure);
    expect(client.getQueryData(options.queryKey)).toBeDefined(); // TanStack still holds stale data.

    const markup = drawer(client);
    expect(markup).toContain('role="alert"');
    expect(markup).toContain('drawer.detailError: errors.NOT_FOUND (test-request)');
    expect(markup).toContain('drawer.retry');
    expect(markup).toContain('syncState.synced');
    expect(renderedTimes(markup)).toContain('2026-01-01T00:00:00Z');
    expect(markup).not.toContain('12345');
    expect(markup).not.toContain('raw error not shown');
    expect(markup).not.toContain('outdated route');
    expect(markup).not.toContain('actions.suspend');
    expect(markup).not.toContain('actions.edit');
    expect(api.getRoute).toHaveBeenCalledTimes(1);
    client.clear();
  });

  it('labels the configured port without claiming receivers or failed nodes are listening', () => {
    const client = new QueryClient();
    const port = 47101;
    client.setQueryData(routeDetailQueryOptions(ID).queryKey, {
      ...row(ID, 'active', 'managed tunnel'),
      listen_port_start: port,
      listen_port_end: port + 1,
    });
    // Only the current listener can report a port. Ignore a stale failed observation.
    const statuses: RouteNodeStatusResponse[] = [
      {
        route_id: ID, node_id: 'receiver-node', state: 'synced', applied_version: 2,
        updated_at: '2026-01-01T00:00:01Z', actual_listen_port: null,
      },
      {
        route_id: ID, node_id: 'bound-node', state: 'bound', applied_version: 2,
        updated_at: '2026-01-01T00:00:03Z', actual_listen_port: 48101,
      },
      {
        route_id: ID, node_id: 'ready-node', state: 'received', applied_version: 2,
        updated_at: '2026-01-01T00:00:04Z', actual_listen_port: port,
      },
      {
        route_id: ID, node_id: 'failed-node', state: 'failed', applied_version: 2,
        updated_at: '2026-01-01T00:00:02Z', actual_listen_port: port,
        last_error: 'AddrInUse: port already in use',
      },
    ];
    client.setQueryData(['routes', ID, 'status'], statuses);

    const markup = drawer(client);
    const [overview, nodeStatus = ''] = markup.split('aria-label="drawer.nodeStatus"');
    expect(overview).toContain('drawer.configuredPort');
    expect(overview).toContain('47101-47102');
    expect(nodeStatus).not.toContain('47101');
    expect(nodeStatus).toContain('drawer.listenerNotVerified');
    expect(nodeStatus).toContain('drawer.observedPort');
    expect(nodeStatus).toContain('48101');
    expect(nodeStatus).toContain('syncState.bound');
    expect(nodeStatus).toContain('syncState.received');
    expect(nodeStatus).toContain('syncState.synced');
    expect(nodeStatus).toContain('syncState.failed');
    expect(nodeStatus).toContain('drawer.statusUpdatedAt');
    expect(renderedTimes(nodeStatus)).toEqual([
      '2026-01-01T00:00:01Z', '2026-01-01T00:00:03Z', '2026-01-01T00:00:04Z', '2026-01-01T00:00:02Z',
    ]);
    expect(nodeStatus).toContain('drawer.syncReason');
    expect(nodeStatus).toContain('AddrInUse: port already in use');
    client.clear();
  });

  it.each([
    ['2001:DB8::1234', '[2001:DB8::1234]:8443'],
    ['192.0.2.8', '192.0.2.8:8443'],
    ['target.example.invalid', 'target.example.invalid:8443'],
  ])('renders the target endpoint for %s without changing the valid DTO', (host, endpoint) => {
    const draft = emptyRouteForm('11111111-1111-4111-8111-111111111111');
    draft.targets = [{ ...emptyTarget(), host, port: '8443' }];
    expect(validateRouteForm(draft, 'admin')).toEqual({});
    const payload = buildCreatePayload(draft);
    expect(payload.targets).toMatchObject([{ host, port: 8443 }]);

    const client = new QueryClient();
    const { queryKey } = routeDetailQueryOptions(ID);
    const route: RouteResponse = { ...payload, id: ID, lifecycle_state: 'active', traffic_used_bytes: 0 };
    client.setQueryData(queryKey, route);
    try {
      expect(drawer(client)).toContain(`>drawer.targets</dt><dd>${endpoint}</dd>`);
      expect(client.getQueryData<RouteResponse>(queryKey)?.targets).toMatchObject([{ host, port: 8443 }]);
    } finally {
      client.clear();
    }
  });

  it('shows a loading drawer for a new selection without borrowing another rule', () => {
    const client = new QueryClient();
    client.setQueryData(routeDetailQueryOptions(ID).queryKey, row(ID, 'active', 'different rule'));
    const markup = drawer(client, 'rule-2');
    expect(markup).toContain('role="dialog"');
    expect(markup).toContain('role="status"');
    expect(markup).toContain('drawer.loading');
    expect(markup).toContain('rule-2');
    expect(markup).not.toContain('different rule');
    expect(markup).not.toContain('actions.edit');
    client.clear();
  });
});
