import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../../../components/shared/FormField';
import { useSession } from '../../auth/useSession';
import { getRouteStatus, type RouteResponse } from '../../routes/routesApi';
import type { ListenerResult } from './api';
import { ProbingNodeField } from './DiagnosticNode';
import { isUuid } from './forms';

type Selection = { scope: string; id: string };

export function useIngress(route: RouteResponse | undefined, busy: boolean) {
  const { me } = useSession();
  const { t } = useTranslation('diag');
  const operator = me?.role === 'super_admin';
  const pinned = route?.pinned_ingress_node_id;
  const scope = [route?.id, route?.config_revision, pinned].join('.');
  const [selection, select] = useState<Selection>();
  const query = useQuery({
    queryKey: ['routes', 'diagnostic-ingress', me?.user_id, me?.tenant_id, scope],
    queryFn: () => getRouteStatus(route!.id),
    enabled: !!route && !pinned, retry: false, gcTime: 0, refetchInterval: 30000,
  });
  const hops = new Set(route?.hops?.map(h => h.node_id));
  const options = pinned && isUuid(pinned) ? [pinned] : (query.data ?? []).flatMap(row =>
    row.route_id === route?.id && !hops.has(row.node_id) && isUuid(row.node_id)
    && (!route?.config_revision || route.config_revision === row.config_revision)
    && row.state === 'synced' && row.applied_version > 0 && !!row.actual_listen_port
      ? [row.node_id] : []);
  const manual = operator && !pinned && (!route || (!query.isPending && !options.length));
  const prior = selection?.scope === scope ? selection.id : '';
  const node = manual || options.includes(prior) ? prior : options.length === 1 && !prior ? options[0] : '';
  const change = (id:string) => select({ scope, id });
  const label = t('listener.entry');
  const field = manual
    ? <ProbingNodeField id="diag-segment-node" value={node} onChange={change} disabled={busy} />
    : <FormField id="diag-segment-node" label={label}>
      <select id="diag-segment-node" value={node} className="rv-field" disabled={busy || !!pinned || !options.length}
        onChange={event => change(event.target.value)}>
        <option value="" disabled>{t(route && !query.isLoading && !options.length ? 'listener.none' : 'chooseNode')}</option>
        {options.map((id,i) => <option key={id} value={id}>
          {operator ? id : label + ' ' + (i + 1)}
        </option>)}
      </select>
    </FormField>;
  return { node, field, operator, key: scope + '.' + node,
    supported: !!node && !!route && route.lifecycle_state === 'active' && route.direction === 'forward'
      && route.protocol === 'tcp' && !!route.hops?.length && route.hops[0].origin === 'local' };
}

export type ListenerState = { key: string; data: 'loading' | 'failed' | ListenerResult };

export function ListenerReport({ result }: { result?: ListenerState['data'] }) {
  const { t } = useTranslation('diag');
  if (!result) return <p className="text-xs text-muted-foreground">{t('listener.hint')}</p>;
  if (result === 'failed' || result === 'loading') return <p role={result === 'failed' ? 'alert' : 'status'}>
    {t('listener.' + result)}
  </p>;
  return <section className="space-y-1 text-xs" data-listener-status="" aria-live="polite">
    <p className={result.listening ? 'text-accent' : 'text-danger'}>
      {t(result.listening ? 'listener.bound' : 'listener.unbound')}
    </p>
    <p className={result.reachable ? 'text-accent' : 'text-danger'}>
      {t(result.reachable ? 'listener.reachable' : 'listener.blocked', { ms: Number(result.latency_ms.toFixed(3)) })}
    </p>
    {result.listening && !result.reachable && <p>{t('listener.filter')}</p>}
  </section>;
}
