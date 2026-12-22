import { Link, useInRouterContext } from 'react-router';
import { Panel, usePanel } from '../../components/shared/Panel';
import { Activity, ChartColumn, Pencil, Settings2, Route, TriangleAlert } from 'lucide-react';
import './rule-dialog.css';
import { useRoutePathOptions } from '../../app/plugins';
import { RouteDiagnostics } from './RouteLive';
import { RuleState, TrafficMeter } from './RuleDisplay';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { HopChainBadge } from '@/components/shared/HopChainBadge';
import { formatHostPort } from '../../lib/hostPort';
import { formatBytes, formatMultiplier } from './routeForm';
import { AddressSetup, RulePath, RuleSpeed } from './console/RuleSummary';
import { isPathWithheld, ruleManagement } from './routeAccess';
import { isApiClientError } from '../../api/client';
import { clientAddress } from './console/routing';
import { localizedError } from './routeErrors';
import { routeDetailQueryOptions } from './routeDetailQuery';
import {
  adjustRouteTraffic,
  deleteRoute,
  extendRoute,
  getRouteStatus,
  listRouteRollups,
  resumeRoute,
  suspendRoute,
  type BucketType,
  type RouteResponse,
  type NodeResponse,
  type NodeGroupResponse,
} from './routesApi';

export interface RouteDetailDrawerProps {
  routeId: string;
  canDiagnose?: boolean;
  actor?: string | null;
  nodes?: NodeResponse[];
  groups?: readonly NodeGroupResponse[];
  onClose: () => void;
  onEdit: (route: RouteResponse) => void;
}

const BUCKETS: BucketType[] = ['minute', 'hour', 'day'];
const BUCKET_WIDTH_MS: Record<BucketType, number> = { minute: 60_000, hour: 3_600_000, day: 86_400_000 };
const ROLLUP_PAGE_SIZE = 30;

export function recentRollupBounds(bucket: BucketType, clickMs: number): { from: string; to: string } {
  const width = BUCKET_WIDTH_MS[bucket];
  // Route rollups use UTC, with inclusive bounds on the bucket starts.
  const lastStart = Math.floor(clickMs / width) * width - width;
  return {
    from: new Date(lastStart - (ROLLUP_PAGE_SIZE - 1) * width).toISOString(),
    to: new Date(lastStart).toISOString(),
  };
}

type SelectedRollupWindow = ReturnType<typeof recentRollupBounds> & { routeId: string; bucket: BucketType };

/**
 * Rule detail includes summary, hop chain, per-node
 * sync status (polled while open, not a socket check), traffic
 * rollups (dual track: billed vs wire), and lifecycle actions whose
 * endpoints are landed: suspend/resume, extend, traffic adjust, delete.
 */
export function RouteDetailDrawer({ routeId, canDiagnose, actor, nodes, groups, onClose, onEdit }: RouteDetailDrawerProps) {
  const { t, i18n } = useTranslation('routes');
  const { t: tb } = useTranslation('billing');
  const queryClient = useQueryClient();
  const routed = useInRouterContext();
  const Details = useRoutePathOptions().pathEditor?.Details;
  const panel = usePanel(onClose);
  const [bucket, setBucket] = useState<BucketType>('hour');
  const [selectedWindow, setSelectedWindow] = useState<SelectedRollupWindow | null>(null);
  const [extendDays, setExtendDays] = useState('30');
  const [delta, setDelta] = useState('');
  const [resetUsed, setResetUsed] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const confirmation = usePanel(() => setConfirmDelete(false));
  const [applied, setApplied] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const routeQuery = useQuery(routeDetailQueryOptions(routeId));
  // Cached detail can survive a failed refetch. It must not furnish actions
  // on a route that may have been removed or is no longer available.
  const route = routeQuery.isError ? undefined : routeQuery.data;
  const withheld = isPathWithheld(route);
  const access = ruleManagement(route);
  const canAdjustRule = !access || access === 'unavailable';
  const canDelete = canAdjustRule || access === 'released';
  const endpoint = route && route.listen_port_start > 0 ? clientAddress(route, groups ?? [], nodes ?? []) : null;
  const statusQuery = useQuery({
    queryKey: ['routes', routeId, 'status'],
    queryFn: () => getRouteStatus(routeId),
    refetchInterval: 15_000,
  });
  const bounds = selectedWindow && selectedWindow.routeId === routeId && selectedWindow.bucket === bucket
    ? { from: selectedWindow.from, to: selectedWindow.to } : null;
  const rollupKey = ['routes', routeId, 'rollups', bucket] as const;
  const rollupParams = { bucket_type: bucket, page: 1, per_page: ROLLUP_PAGE_SIZE };
  const rollupQuery = useQuery({
    queryKey: bounds ? [...rollupKey, bounds] as const : rollupKey,
    queryFn: async (context) => {
      if (!bounds) return listRouteRollups(routeId, rollupParams);
      // The adapter does not abort transport. Discard completion after
      // the observer has left this bounded view.
      const { signal } = context;
      const rows = await listRouteRollups(routeId, { ...rollupParams, ...bounds });
      signal.throwIfAborted();
      return rows;
    },
    ...(bounds ? { retry: false, gcTime: 0 } : {}),
  });
  const rollupItems = rollupQuery.isSuccess && !rollupQuery.isPlaceholderData ? rollupQuery.data.items : undefined;

  const viewRecentRollups = () => {
    const recent = recentRollupBounds(bucket, Date.now());
    setSelectedWindow((current) => current && current.routeId === routeId && current.bucket === bucket
      && current.from === recent.from && current.to === recent.to ? current : { routeId, bucket, ...recent });
  };

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['routes'] });
  };
  const run = async (fn: () => Promise<unknown>): Promise<boolean> => {
    setApplied(false);
    setActionError(null);
    try {
      await fn();
      setApplied(true);
      invalidate();
      return true;
    } catch (e) {
      setActionError(localizedError(e, t));
      if (isApiClientError(e) && (e.code === 'CONFLICT' || e.code === 'FORBIDDEN')) invalidate();
      return false;
    }
  };

  const suspendMut = useMutation({ mutationFn: () => run(() => suspendRoute(routeId)) });
  const resumeMut = useMutation({ mutationFn: () => run(() => resumeRoute(routeId)) });
  const extendMut = useMutation({
    mutationFn: () => {
      const days = Number(extendDays);
      return run(() => extendRoute(routeId, Number.isFinite(days) && days !== 0 ? { extend_days: days } : {}));
    },
  });
  const adjustMut = useMutation({
    mutationFn: () => {
      const body: { delta_bytes?: number; reset_used?: boolean } = {};
      const n = Number(delta);
      if (delta.trim() && Number.isFinite(n)) body.delta_bytes = n;
      if (resetUsed) body.reset_used = true;
      return run(() => adjustRouteTraffic(routeId, body));
    },
  });
  const deleteMut = useMutation({
    mutationFn: async () => {
      // N2: close only on success — a failed delete keeps the dialog + error visible.
      const ok = await run(() => deleteRoute(routeId));
      if (ok) { confirmation.close(); panel.close(); }
    },
  });

  const pct = route?.traffic_limit_bytes == null ? null : route.traffic_limit_bytes === 0 ? 100
    : Math.min(100, Math.round((route.traffic_used_bytes / route.traffic_limit_bytes) * 100));
  const actionsBusy = routeQuery.isFetching || suspendMut.isPending || resumeMut.isPending ||
    extendMut.isPending || adjustMut.isPending || deleteMut.isPending;
  const validDays = /^\d+$/.test(extendDays.trim()) && Number(extendDays) > 0 && Number(extendDays) <= 2_147_483_647;
  const validDelta = /^[+-]?\d+$/.test(delta.trim()) && Number.isSafeInteger(Number(delta));
  const canAdjust = delta.trim() ? validDelta : resetUsed;
  const inputClass = 'rv-field';
  const btnClass = 'rv-btn text-xs';

  return (
    <Panel panel={panel} className="rt-modal" icon={Route} busy={deleteMut.isPending}
      title={route ? route.remark || t('list.portName', { port: route.listen_port_start }) : t('drawer.title')} subtitle={route ? t('drawer.title') : routeId}>
      <div className="rv-panel-body rt-modal-body rt-detail">
        {routeQuery.isPending ? <p role="status" className="text-xs text-muted-foreground">{t('drawer.loading')}</p> : null}
        {routeQuery.isError ? (
          <div className="rt-error flex items-center gap-2">
            <p role="alert" className="text-danger">{t('drawer.detailError', { error: localizedError(routeQuery.error, t) })}</p>
            <button type="button" className={btnClass} disabled={routeQuery.isFetching}
              onClick={() => void routeQuery.refetch()}>{t('drawer.retry')}</button>
          </div>
        ) : null}

        {route ? (
          <section aria-label={t('drawer.overview')} className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <RuleState rule={route} />
              <RuleSpeed rule={route} />
              <span className="text-xs text-muted-foreground">{t(`protocol.${route.protocol}`)}</span>
              <span className="text-xs text-muted-foreground">
                {t('drawer.configuredPort')}: {route.listen_port_start > 0 ? `${route.listen_port_start}${route.listen_port_end !== route.listen_port_start ? `-${route.listen_port_end}` : ''}` : t('portMode.auto')}
              </span>
              {route.multiplier_override_bps != null ? (
                <span className="text-xs text-muted-foreground">{t('fields.multiplierOverride')}: {formatMultiplier(route.multiplier_override_bps, i18n.language)}</span>
              ) : null}
            </div>
            {!!route.tags?.length && <div className="flex flex-wrap gap-1" aria-label={t('fields.tags')}>
              {route.tags.map((tag, i) => <bdi key={i} className="rv-badge break-all">#{tag}</bdi>)}
            </div>}
            {endpoint && !endpoint.startsWith(':') ?
              <p className="break-all text-sm">{t('drawer.clientEndpoint')} <code className="select-all">{endpoint}</code></p> :
              <AddressSetup rule={route} />}
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer">{t('drawer.identifiers')}</summary>
              <p>{t('drawer.ruleId')} · <code>{route.id}</code></p>
              <p>{t('fields.workspaceId')} · <code>{route.workspace_id}</code></p>
            </details>
            <RulePath rule={route} nodes={nodes ?? []} groups={groups ?? []} detail />
            {!!route.hops?.length && <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer">{t('console:technical')}</summary>
              <HopChainBadge hops={route.hops} />
            </details>}
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <div><dt className="text-xs text-muted-foreground">{t('columns.traffic')}</dt>
                <dd>{formatBytes(route.traffic_used_bytes, i18n.language)}{route.traffic_limit_bytes != null ? ` / ${formatBytes(route.traffic_limit_bytes, i18n.language)}` : ''}
                  {route.traffic_limit_bytes === 0 && <span className="text-danger"> · {t('traffic.exhausted')}</span>}</dd></div>
              <div><dt className="text-xs text-muted-foreground">{t('traffic.resetAt')}</dt>
                <dd>{route.traffic_reset_at ? new Date(route.traffic_reset_at).toLocaleString(i18n.language) : '—'}</dd></div>
              <div><dt className="text-xs text-muted-foreground">{t('fields.expiresAt')}</dt>
                <dd>{route.expires_at ? new Date(route.expires_at).toLocaleString(i18n.language) : '—'}</dd></div>
              <div><dt className="text-xs text-muted-foreground">{t('drawer.targets')}</dt>
                <dd>{withheld ? '—' : route.targets.map((tg) => formatHostPort(tg.host, tg.port)).join(', ')}</dd></div>
            </dl>
            {pct != null ? <TrafficMeter percent={pct} label={t('columns.traffic')} /> : null}
          </section>
        ) : null}

        <section aria-label={t('drawer.nodeStatus')} className="space-y-2">
          <h3><Activity aria-hidden />{t('drawer.nodeStatus')}</h3>
          {statusQuery.isError ? <p role="alert" className="rt-error">{localizedError(statusQuery.error, t)}</p> : null}
          <p className="text-xs text-muted-foreground">{t('drawer.listenerNotVerified')}</p>
          {statusQuery.isPending ? <p className="text-xs text-muted-foreground">{t('drawer.loading')}</p> : null}
          {statusQuery.isSuccess && statusQuery.data.length === 0 ? <p className="text-xs text-muted-foreground">{t('drawer.noStatus')}</p> : null}
          <ul className="space-y-1">
            {(statusQuery.isSuccess ? statusQuery.data : []).map((s) => (
              <li key={s.node_id} className="rounded-lg bg-muted p-3 text-xs">
                <bdi className="font-medium">{nodes?.find(n => n.id === s.node_id)?.name || s.node_id.slice(0, 8)}</bdi>{' · '}
                {t(`syncState.${s.state}`)}{' · v'}
                {s.applied_version}{' · '}
                {s.desired_version != null && s.reported_version != null &&
                  <span>{t('drawer.generations', { desired: s.desired_version, reported: s.reported_version })} · </span>}
                {s.config_revision && <span title={s.config_revision}>{t('drawer.revision')} {s.config_revision.slice(0, 10)} · </span>}
                {route && s.route_id === route.id && (s.state === 'bound' || s.state === 'synced')
                  && (!s.config_revision || !route.config_revision || s.config_revision === route.config_revision)
                  && (s.desired_version == null || s.reported_version === s.desired_version) && s.actual_listen_port != null
                  && Number.isInteger(s.actual_listen_port) && s.actual_listen_port > 0 && s.actual_listen_port <= 65535
                  && <span>{t('drawer.observedPort')} {s.actual_listen_port} · </span>}
                <span className="text-muted-foreground">
                  {t('drawer.statusUpdatedAt')}: <time dateTime={s.updated_at}>{new Date(s.updated_at).toLocaleString(i18n.language)}</time>
                </span>
                {s.last_error ? <span className="block text-danger">{t('drawer.syncReason')}: {s.last_error}</span> : null}
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={btnClass} disabled={statusQuery.isFetching}
              onClick={() => void statusQuery.refetch()}>{t('drawer.refreshStatus')}</button>
            {route && !withheld && routed && canDiagnose && <Link to={'/diag?rule_id=' + encodeURIComponent(route.id)} className={btnClass}>{t('drawer.diagnose')}</Link>}
          </div>
        </section>

        {route && !withheld && Details && <Details route={route} nodes={nodes ?? []} groups={groups ?? []} />}
        {route && !withheld && canDiagnose && actor && statusQuery.isSuccess &&
          <RouteDiagnostics key={actor + route.id} actor={actor} route={route}
            statuses={statusQuery.data} nodes={nodes ?? []} />}
        {route ? (
          <section aria-label={t('drawer.actions')} aria-busy={actionsBusy} className="space-y-3 border-t border-border pt-3">
            <h3><Settings2 aria-hidden />{t('drawer.actions')}</h3>
            {access && <p className="text-muted-foreground">{t('management.' + access)}</p>}
            {actionError ? <p role="alert" className="rt-error">{actionError}</p> : null}
            {applied ? <p role="status" className="text-accent">{t('drawer.updated')}</p> : null}
            <div className="flex flex-wrap gap-2">
              {!access && <button type="button" className="rv-btn rv-primary text-xs" disabled={actionsBusy} onClick={() => onEdit(route)}>
                <Pencil aria-hidden />{t('actions.edit')}
              </button>}
              {route.lifecycle_state === 'suspended' ? !access &&
                <button type="button" className={btnClass} disabled={actionsBusy} onClick={() => void resumeMut.mutateAsync()}>{t('actions.resume')}</button>
                : canAdjustRule && <button type="button" className={btnClass} disabled={actionsBusy} onClick={() => void suspendMut.mutateAsync()}>{t('actions.suspend')}</button>}
              {canDelete && <button type="button" className="rv-btn rv-danger text-xs" disabled={actionsBusy}
                onClick={() => { setActionError(null); setConfirmDelete(true); }}>{t('actions.delete')}</button>}
            </div>
            {canDelete && confirmDelete ? (
              <Panel panel={confirmation} role="alertdialog" icon={TriangleAlert}
                title={t('drawer.confirmDelete')} busy={deleteMut.isPending}>
                <div className="rv-panel-body rt-modal-body">
                  <h3 className="text-lg font-semibold">{t('drawer.deleteHint')}</h3>
                  <p>{route.remark || route.id}</p>
                  {actionError ? <p role="alert" className="rt-error">{actionError}</p> : null}
                </div>
                <footer className="rv-panel-foot">
                  <button className="rv-btn" disabled={deleteMut.isPending} data-initial-focus onClick={confirmation.close}>{t('wizard.cancel')}</button>
                  <button type="button" className="rv-btn rv-danger"
                    disabled={actionsBusy} onClick={() => void deleteMut.mutateAsync()}>{t('drawer.confirmDelete')}</button>
                </footer>
              </Panel>
            ) : null}
            {canAdjustRule && <details className="rt-fold">
              <summary>{t('drawer.adjustments')}</summary>
              <div className="space-y-3">
                <div className="rt-adjust">
                  <label className="flex-1 text-xs text-muted-foreground">{t('drawer.extendDays')}
                    <input className={inputClass} inputMode="numeric" value={extendDays} disabled={actionsBusy}
                      aria-invalid={!validDays} onChange={(e) => setExtendDays(e.target.value)} />
                    {!validDays ? <span role="alert" className="text-danger">{t('validation.positiveInt')}</span> : null}
                  </label>
                  <button type="button" className={btnClass} disabled={actionsBusy || !validDays} onClick={() => void extendMut.mutateAsync()}>{t('actions.extend')}</button>
                </div>
                <div className="rt-adjust">
                  <label className="flex-1 text-xs text-muted-foreground">{t('drawer.deltaBytes')}
                    <input className={inputClass} inputMode="text" placeholder="-1048576" value={delta} disabled={actionsBusy}
                      aria-invalid={Boolean(delta.trim()) && !validDelta} onChange={(e) => setDelta(e.target.value)} />
                    {delta.trim() && !validDelta ? <span role="alert" className="text-danger">{t('validation.integer')}</span> : null}
                  </label>
                  <label className="flex items-center gap-1.5 pb-2 text-xs text-muted-foreground">
                    <input type="checkbox" disabled={actionsBusy} checked={resetUsed} onChange={(e) => setResetUsed(e.target.checked)} className="h-4 w-4 accent-primary" />
                    {t('drawer.resetUsed')}
                  </label>
                  <button type="button" className={btnClass} disabled={actionsBusy || !canAdjust} onClick={() => void adjustMut.mutateAsync()}>{t('actions.adjustTraffic')}</button>
                </div>
              </div>
            </details>}
          </section>
        ) : null}
        <details className="rt-fold space-y-2">
          <summary><ChartColumn size={17} aria-hidden />{tb('rollup.title')}</summary>
          <div className="flex items-center justify-between">
            <label htmlFor="rt-bucket">{tb('rollup.bucket')}</label>
            <select id="rt-bucket" className="rv-field w-auto" value={bucket}
              onChange={(e) => {
                const next = e.currentTarget.value as BucketType;
                if (next === bucket) return;
                setSelectedWindow(null);
                setBucket(next);
              }} aria-label={tb('rollup.bucket')}>
              {BUCKETS.map((b) => <option key={b} value={b}>{tb(`rollup.bucket_${b}`)}</option>)}
            </select>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={btnClass} onClick={viewRecentRollups}>{tb('rollup.viewRecent')}</button>
            {bounds ? (
              <button type="button" className={btnClass} onClick={() => setSelectedWindow(null)}>{tb('rollup.clearRecent')}</button>
            ) : null}
          </div>
          {bounds ? (
            <>
              <p className="break-words text-xs text-muted-foreground">{tb('rollup.recentBounds', bounds)}</p>
              <p className="text-xs text-muted-foreground">{tb('rollup.recentNote')}</p>
            </>
          ) : null}
          {rollupQuery.isError ? (
            <p role="alert" className="text-xs text-danger">{tb(bounds ? 'rollup.recentLoadError' : 'rollup.loadError')}</p>
          ) : bounds && (rollupQuery.isPending || rollupQuery.isPlaceholderData) ? (
            <p role="status" className="text-xs text-muted-foreground">{tb('rollup.recentLoading')}</p>
          ) : bounds && rollupItems?.length === 0 ? (
            <p role="status" className="text-xs text-muted-foreground">{tb('rollup.recentEmpty')}</p>
          ) : null}
          {!bounds && rollupItems?.length === 0 ? (
            <p className="rt-info" role="status">{t('drawer.noRollups')}</p>
          ) : null}
          <div className="overflow-x-auto">
            <table className="rv-table text-xs">
              <thead><tr className="text-muted-foreground">
                <th className="py-1 pr-2">{tb(bounds ? 'rollup.bucketStartUtc' : 'rollup.bucketStart')}</th>
                <th className="py-1 pr-2">{tb('rollup.rawIn')}</th>
                <th className="py-1 pr-2">{tb('rollup.rawOut')}</th>
                <th className="py-1 pr-2">{tb('rollup.wire')}</th>
                <th className="py-1">{tb('rollup.billed')}</th>
              </tr></thead>
              <tbody>
                {(rollupItems ?? []).map((r) => (
                  <tr key={r.bucket_start} className="border-t border-border/60">
                    <td className="py-1 pr-2">{bounds ? (
                      <time dateTime={r.bucket_start}>{new Date(r.bucket_start).toLocaleString(i18n.language, { timeZone: 'UTC' })}</time>
                    ) : new Date(r.bucket_start).toLocaleString(i18n.language)}</td>
                    <td className="py-1 pr-2">{formatBytes(r.raw_in_bytes, i18n.language)}</td>
                    <td className="py-1 pr-2">{formatBytes(r.raw_out_bytes, i18n.language)}</td>
                    <td className="py-1 pr-2">{formatBytes(r.wire_bytes, i18n.language)}</td>
                    <td className="py-1">{formatBytes(r.billed_bytes, i18n.language)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-xs text-muted-foreground">{tb('tracks.ingressOnly')} · {tb('tracks.nodeNic')}</p>
        </details>
      </div>
    </Panel>
  );
}
