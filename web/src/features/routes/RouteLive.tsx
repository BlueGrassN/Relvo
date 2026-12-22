import { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { useQueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { usePanelEvents } from '@/app/PanelEvents';
import { createRingLogViewer } from '../nodes/diag/ringLog';
import { formatRate } from './limits/rates';
import type { NodeResponse, RouteNodeStatusResponse, RouteResponse } from './routesApi';

const unsigned = z.int().nonnegative();
const sample = z.object({
  route_id: z.uuid(), workspace_id: z.uuid(), node_id: z.uuid(), version: unsigned,
  raw_in_bps: unsigned, raw_out_bps: unsigned, active_tcp: unsigned, active_udp: unsigned,
  collected_at_unix: unsigned,
});
const maxAge = 30_000;
export type Rate = z.infer<typeof sample>;
type Filter = { routeId: string; workspace: string; node?: string; version?: number };

export function acceptedRate(data: unknown, filter: Filter, now: number): Rate | null {
  const row = sample.safeParse(data);
  if (!row.success) return null;
  const value = row.data;
  const age = now - value.collected_at_unix * 1000;
  return value.route_id === filter.routeId && value.workspace_id === filter.workspace
    && (!filter.node || value.node_id === filter.node)
    && (filter.version == null || value.version === filter.version)
    && age >= -5000 && age < maxAge ? value : null;
}

/** A viewer only receives measurements for the currently open route. The
 * member view combines active ingress samples without exposing node ids. */
export function RouteRates({ routeId, workspace, node, version }: Filter) {
  const { t } = useTranslation('routes');
  const { subscribe } = usePanelEvents();
  const [rates, setRates] = useState<Map<string, Rate>>(() => new Map());
  useEffect(() => {
    const expiry = setInterval(() => {
      setRates(rows => {
        const current = new Map([...rows].filter(([, r]) => Date.now() - r.collected_at_unix * 1000 < maxAge));
        return current.size === rows.size ? rows : current;
      });
    }, 2_000);
    const unsubscribe = subscribe(event => {
      if (event.type === 'resync.required') return setRates(new Map());
      if (event.type !== 'route.rate') return;
      const rate = acceptedRate(event.data, { routeId, workspace, node, version }, Date.now());
      if (!rate) return;
      setRates(rows => {
        const last = rows.get(rate.node_id);
        if (last && (last.version > rate.version || last.collected_at_unix > rate.collected_at_unix)) return rows;
        return new Map(rows).set(rate.node_id, rate);
      });
    });
    return () => { clearInterval(expiry); unsubscribe(); };
  }, [routeId, workspace, node, version, subscribe]);

  const values = [...rates.values()];
  const sum = (field: 'raw_in_bps' | 'raw_out_bps' | 'active_tcp' | 'active_udp') =>
    values.reduce((n, row) => n + row[field], 0);
  return (
    <div className="space-y-1 text-xs" data-route-rates>
      <strong>{t('drawer.live')}</strong>
      {values.length ? <>
        <div>↑ {formatRate(sum('raw_in_bps'), '0 Mbps')} · ↓ {formatRate(sum('raw_out_bps'), '0 Mbps')}</div>
        <div className="text-muted-foreground">{t('drawer.connections', { tcp: sum('active_tcp'), udp: sum('active_udp') })}</div>
      </> : <p className="text-muted-foreground">{t('drawer.waiting')}</p>}
    </div>
  );
}

function RouteErrors({ actor, routeId, node }: { actor: string; routeId: string; node: string }) {
  const { t, i18n } = useTranslation('nodes');
  const query = useQueryClient();
  const viewer = useMemo(() => createRingLogViewer(query), [query]);
  const view = useSyncExternalStore(viewer.subscribe, viewer.getSnapshot, viewer.getSnapshot);
  useEffect(() => {
    viewer.open({ id: node, name: '' }, actor, routeId);
    const refresh = () => {
      const current = viewer.getSnapshot();
      if (current && !document.hidden) void viewer.load(current);
    };
    refresh();
    const poll = setInterval(refresh, 5000);
    return () => { clearInterval(poll); viewer.close(); };
  }, [actor, routeId, node, viewer]);
  if (!view || view.actor !== actor || view.node.id !== node || view.filters.routeId !== routeId) return null;
  const { result } = view;
  if (result.status === 'failed') return <p role="alert" className="text-danger">{t(result.errorKey)}</p>;
  if (result.status !== 'ready') return <p role="status">{t('log.loading')}</p>;
  if (!result.entries.length) return <p role="status">{t('log.empty')}</p>;
  return (
    <ol className="max-h-64 divide-y divide-border overflow-auto" data-route-errors>
      {result.entries.map((row, index) => (
        <li key={index} className="py-2">
          <time dateTime={row.timestamp}>{new Date(row.timestamp).toLocaleString(i18n.language)}</time>
          <span className="mx-2 text-danger">{t('log.levels.' + row.level)}</span>
          <bdi>{t('routes:drawer.reason.' + row.message, { defaultValue: t('routes:drawer.reason.unknown') })}</bdi>
        </li>
      ))}
    </ol>
  );
}

export function RouteDiagnostics({ actor, route, statuses, nodes }: {
  actor: string; route: RouteResponse; statuses: RouteNodeStatusResponse[]; nodes: NodeResponse[];
}) {
  const { t } = useTranslation('routes');
  const [selected, setSelected] = useState('');
  const [expanded, setExpanded] = useState(false);
  const available = statuses.filter(s => s.route_id === route.id
    && (!route.config_revision || !s.config_revision || s.config_revision === route.config_revision));
  const current = available.find(s => s.node_id === selected) ?? available[0];
  if (!current) return null;
  const node = current.node_id;
  return (
    <section className="space-y-2 text-xs" aria-label={t('drawer.live')}>
      <label className="block">
        {t('drawer.sourceNode')}
        <select className="rv-field mt-1" value={node} onChange={e => setSelected(e.currentTarget.value)}>
          {available.map(s => <option key={s.node_id} value={s.node_id}>{nodes.find(n => n.id === s.node_id)?.name ?? s.node_id}</option>)}
        </select>
      </label>
      <RouteRates key={node + ':' + current.applied_version} routeId={route.id} workspace={route.workspace_id}
        node={node} version={current.applied_version} />
      <details className="rt-fold" data-route-log onToggle={e => setExpanded(e.currentTarget.open)}>
        <summary>{t('drawer.ruleLog')}</summary>
        <p className="text-muted-foreground">{t('drawer.ruleLogHint')}</p>
        {expanded && <RouteErrors key={node} actor={actor} routeId={route.id} node={node} />}
      </details>
    </section>
  );
}
