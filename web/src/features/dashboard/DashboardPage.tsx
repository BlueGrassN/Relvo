import { Link, useLocation } from 'react-router';
import { lazy } from 'react';
import { DesignContext, type DesignPeriod } from './designModel';
import { ThemeContext } from '../../app/theme';
import { StudioSummary } from './StudioSummary';
import { StudioTrend } from './StudioTrend';
import { StudioRanking } from './StudioRanking';
import { GettingStarted, type SetupTask } from './GettingStarted';
import { ArrowLeftRight, CalendarDays, Gauge, Plus, RefreshCw, Route, ChevronDown, Activity } from 'lucide-react';
import { useIsFetching, useQuery, useQueryClient } from '@tanstack/react-query';
import { useContext, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { usePanelEvents } from '@/app/PanelEvents';
import { canOpenPage } from '../../app/pageAccess';
import { useShellContext } from '@/app/shellContext';
import { useSession } from '@/features/auth/useSession';
import {
  alertsSectionState,
  alignBuckets,
  bucketWindow,
  formatBytes,
  hasNicSeries,
  parseDiagSegments,
  quotaRemaining,
  trafficCardState,
  trafficWindows,
  type BucketType,
  type ChartPoint,
  type DiagSegment,
} from './aggregate';
import {
  dashboardKeys,
  fetchAggregatedRollups,
  fetchAllGrants,
  fetchAllNodes,
  fetchAllRoutes,
} from './dashboardApi';
import { AlertSummary } from './AlertSummary';
import { RuleSummary } from './RuleSummary';
import './overview.css';
import { NodeMonthlyTable } from './NodeMonthlyTable';
import { findOnlineIngress } from './ingress';
import { DashboardArt } from './DashboardArt';
import { NodeSummary } from './NodeSummary';
import { OverviewCard } from './OverviewCard';
import { RttHeatmap } from './RttHeatmap';
import { TrafficChart } from './TrafficChart';
/** Safety-net polling when the SSE stream is down or an event is missed. */
const POLL_INTERVAL_MS = 30_000;
const DesignDashboard = lazy(() => import('./DesignDashboard'));
/** In-session diag segment retention (heatmap is session-scoped by design). */
const MAX_SEGMENTS = 500;
/** Quota-family SSE types that invalidate grants+routes+nodes (rollups via scheduleRollups). */
const QUOTA_EVENT_TYPES: ReadonlySet<string> = new Set([
  'quota.grant_changed', 'quota.policy_changed', 'quota_alert', 'quota_exceeded',
  'node_quota_alert', 'node_quota_no_new', 'node_quota_fused', 'node_quota_restored',
]);

/**
 * Network overview with counts, billed and wire traffic for today and
 * the last 30 days, a bucket chart, RTT heatmap and monthly limits.
 * Labels use `dashboard.*` in the `settings` namespace.
 *
 * Realtime: shell `PanelEventsProvider` owns SSE + `resync.required`
 * full invalidation; this page subscribes for TARGETED invalidation
 * (route/node/quota → affected families), accumulates `diag.progress`
 * segments, coalesces rollup-family invalidations (≥1s apart), and
 * keeps a 30s polling fallback.
 *
 * Scoping/perspective: routes/grants pass session tenant as
 * `workspace_id` (unscoped 403s for ordinary users); portal view
 * never fetches/renders operator-only nodes/heatmap/monthly (no gray
 * locks). List failures render explicit errors, never zeros; rollup
 * truncation/failures surface as partial-data footnotes. The single
 * UTC-day query feeds cards AND chart when bucket==='day'.
 */
export function DashboardPage() {
  const { t, i18n } = useTranslation('settings');
  const { t: tCommon } = useTranslation('common');
  const locale = i18n.language;
  const queryClient = useQueryClient();
  const refreshing = useIsFetching({ queryKey: ['dashboard'] }) > 0;
  const { viewMode, registerPaletteCommand } = useShellContext();
  const { subscribe, connected } = usePanelEvents();
  const { me, capabilities } = useSession();
  const [details, setDetails] = useState(false);
  const workspaceId = me?.tenant_id ?? null;
  const isAdminView = viewMode === 'admin';
  const skin = useContext(ThemeContext)?.skin;
  const design = useContext(DesignContext);
  const { search } = useLocation();
  const trafficPage = isAdminView && new URLSearchParams(search).get('view') === 'traffic';
  const ownHome = !!design && isAdminView && !trafficPage;
  const studioHome = ownHome && skin === 'studio';
  const otherHome = ownHome && !studioHome;
  const [range, setPeriod] = useState<DesignPeriod>('24H');
  const period = range === '6H' && skin !== 'grid' ? '24H' : range;
  const chartNodesNeeded = !ownHome || skin === 'flux';
  const overviewRange = useState<BucketType>('minute');
  const detailRange = useState<BucketType>('day');
  const [selectedBucket, setBucket] = studioHome ? overviewRange : detailRange;
  const bucket = otherHome ? (period === '7D' || skin === 'flux' ? 'hour' : 'minute') : selectedBucket;
  const [segments, setSegments] = useState<readonly DiagSegment[]>([]);
  const rollupTimerRef = useRef<number | null>(null);
  const nodesQuery = useQuery({
    queryKey: dashboardKeys.nodes,
    queryFn: fetchAllNodes,
    enabled: isAdminView,
    refetchInterval: POLL_INTERVAL_MS,
  });
  const routesQuery = useQuery({
    queryKey: [...dashboardKeys.routes, workspaceId],
    queryFn: () => fetchAllRoutes(workspaceId),
    refetchInterval: POLL_INTERVAL_MS,
  });
  const grantsQuery = useQuery({
    queryKey: [...dashboardKeys.grants, workspaceId],
    queryFn: () => fetchAllGrants(workspaceId),
    enabled: !ownHome,
    refetchInterval: POLL_INTERVAL_MS,
  });

  const nodes = useMemo(() => (isAdminView && nodesQuery.data?.items) || [], [isAdminView, nodesQuery.data]);
  const routes = useMemo(() => routesQuery.data?.items ?? [], [routesQuery.data]);
  const routeIds = useMemo(() => routes.map((r) => r.id), [routes]);
  const nodeIds = useMemo(() => (isAdminView ? nodes.map((n) => n.id) : []), [nodes, isAdminView]);
  const idsKey = `${routeIds.join(',')}|${nodeIds.join(',')}`;
  const listsLoaded = routesQuery.isSuccess || (isAdminView && nodesQuery.isSuccess);

  // SINGLE UTC-day query: feeds today/30d cards AND the chart when
  // bucket === 'day' (no duplicate day/day30 fan-out).
  const cardsQuery = useQuery({
    queryKey: [...dashboardKeys.rollups, ownHome ? 'overview-days' : 'day30', idsKey],
    enabled: listsLoaded,
    refetchInterval: POLL_INTERVAL_MS,
    queryFn: () => {
      const now = new Date();
      const window = bucketWindow('day', now.getTime());
      // On the 31st the first UTC day is outside the rolling 30-day window.
      if (ownHome && now.getUTCDate() === 31) {
        window.from = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString();
      }
      return fetchAggregatedRollups(routeIds, nodeIds, {
        bucketType: 'day',
        from: window.from,
        to: window.to,
      });
    },
  });
  // Chart-only rollups for minute/hour (day reuses cardsQuery above).
  const chartQuery = useQuery({
    queryKey: [...dashboardKeys.rollups, bucket, !chartNodesNeeded ? 'routes:' + routeIds.join(',') : idsKey],
    enabled: listsLoaded && bucket !== 'day' && (chartNodesNeeded || routeIds.length > 0),
    refetchInterval: POLL_INTERVAL_MS,
    queryFn: () => {
      const window = bucketWindow(bucket, Date.now());
      return fetchAggregatedRollups(routeIds, chartNodesNeeded ? nodeIds : [], {
        bucketType: bucket,
        from: window.from,
        to: window.to,
      });
    },
  });
  const chartData = bucket === 'day' ? cardsQuery.data : chartQuery.data;
  const chartPending = bucket === 'day' ? cardsQuery.isPending : chartQuery.isPending;
  const chartError = bucket === 'day' ? cardsQuery.isError : chartQuery.isError;

  const points: ChartPoint[] = useMemo(
    () => otherHome || (studioHome && routeIds.length) ? [] : alignBuckets(chartData?.routeRows ?? [], chartData?.nodeRows ?? [], bucket),
    [chartData, bucket, otherHome, studioHome, routeIds.length],
  );
  // Successful refetches can keep the same data reference. Each card family
  // evaluates time against its own last success, even after a failed refetch.
  const { totals, hasTodaySample, hasLast30Sample } = useMemo(
    () => trafficWindows(cardsQuery.data?.routeRows ?? [], cardsQuery.dataUpdatedAt),
    [cardsQuery.data, cardsQuery.dataUpdatedAt],
  );
  // Aggregation can succeed even if the route list failed. Include the
  // route query state when deciding what to show on the traffic cards.
  const trafficState = trafficCardState({ routesIsError: routesQuery.isError, routesPending: routesQuery.isPending, cardsIsPending: cardsQuery.isPending, cardsIsError: cardsQuery.isError });
  const alertsState = alertsSectionState({ routesIsError: routesQuery.isError, routesPending: routesQuery.isPending, nodesIsError: nodesQuery.isError, nodesPending: nodesQuery.isPending, isAdminView });
  const quota = useMemo(
    () => (grantsQuery.data ? quotaRemaining(grantsQuery.data.items, grantsQuery.dataUpdatedAt) : null),
    [grantsQuery.data, grantsQuery.dataUpdatedAt],
  );
  const partialNote = (failed: number, truncated: number): string | undefined =>
    failed > 0 || truncated > 0 ? t('dashboard.states.partialRollups', { failed, truncated }) : undefined;
  const cardData = cardsQuery.data;
  const allRoutesFailed = cardData && cardData.attemptedRoutes > 0 && cardData.failedRoutes === cardData.attemptedRoutes;
  const cardDisplay = (hasSample: boolean, billed: number, wire: number) => {
    if (trafficState === 'pending') return { value: '…', sub: t('dashboard.states.loading') };
    if (trafficState === 'error' || allRoutesFailed) return { value: '—', sub: t('dashboard.states.error') };
    if (!hasSample) return { value: '—', sub: t('dashboard.states.empty') };
    return { value: formatBytes(billed, locale), sub: `${t('dashboard.cards.wireLabel')}: ${formatBytes(wire, locale)}` };
  };
  const last30 = cardDisplay(hasLast30Sample, totals.last30Billed, totals.last30Wire);
  const cardsFootnote = partialNote(cardData?.failedRoutes ?? 0, cardData?.truncatedRoutes ?? 0);

  // Minutes have no NIC track. The other views count a denied node as
  // inapplicable only when the session is known to lack the operator role.
  const chartNodes = hasNicSeries(bucket) ? chartData : undefined;
  const role = me?.role;
  const knownNonOperator = typeof role === 'string' && role.trim() !== '' && role !== 'super_admin';
  const deniedNodes = knownNonOperator ? chartNodes?.forbiddenNodes ?? 0 : 0;
  const nodeAttempts = (chartNodes?.attemptedNodes ?? 0) - deniedNodes;
  const attempted = (chartData?.attemptedRoutes ?? 0) + nodeAttempts;
  const failed = (chartData?.failedRoutes ?? 0) + (chartNodes?.failedNodes ?? 0) - deniedNodes;
  const nodeTruncation = deniedNodes > 0 && nodeAttempts === 0 ? 0 : chartNodes?.truncatedNodes ?? 0;
  const chartFootnote = partialNote(failed, (chartData?.truncatedRoutes ?? 0) + nodeTruncation);
  const chartRollupsFailed = points.length === 0 && attempted > 0 && failed === attempted;
  const nameById = useMemo(() => {
    const map = new Map<string, string>();
    for (const node of nodes) map.set(node.id, node.name);
    return map;
  }, [nodes]);

  const onlineCount = nodes.filter((n) => n.status === 'online').length;
  const activeCount = routes.filter((r) => r.lifecycle_state === 'active').length;

  // Targeted realtime invalidation + diag segment accumulation.
  // Rollup-family invalidations (expensive fan-out) are coalesced:
  // at most one scheduled run, ≥1s apart, no matter how many events
  // arrive in a burst. Cheap list families invalidate immediately.
  useEffect(() => {
    const inv = (key: typeof dashboardKeys[keyof typeof dashboardKeys]): void => {
      void queryClient.invalidateQueries({ queryKey: key });
    };
    const scheduleRollups = (): void => {
      if (rollupTimerRef.current !== null) return;
      rollupTimerRef.current = window.setTimeout(() => {
        rollupTimerRef.current = null;
        inv(dashboardKeys.rollups);
        inv(dashboardKeys.monthly);
      }, 1000);
    };
    const unsubscribe = subscribe((event) => {
      if (event.type === 'diag.progress') {
        const received = parseDiagSegments(event.data, new Date().toISOString());
        if (received.length > 0) setSegments((prev) => [...prev, ...received].slice(-MAX_SEGMENTS));
        return;
      }
      if (QUOTA_EVENT_TYPES.has(event.type)) {
        inv(dashboardKeys.grants);
        inv(dashboardKeys.routes);
        inv(dashboardKeys.nodes);
        scheduleRollups();
      } else if (event.type === 'route.status' || event.type === 'route.changed' || event.type === 'route_reactivated') {
        inv(dashboardKeys.routes);
        scheduleRollups();
      // Each dashboard consumes gauges directly. Node inventory and traffic
      // stay on their regular poll instead of refetching for every sample.
      } else if (event.type === 'node.metrics' && !ownHome) {
        inv(dashboardKeys.nodes);
        scheduleRollups();
      }
      // resync.required: shell provider full-invalidates; others have no dashboard surface.
    });
    return () => {
      unsubscribe();
      if (rollupTimerRef.current !== null) window.clearTimeout(rollupTimerRef.current);
      rollupTimerRef.current = null;
    };
  }, [subscribe, queryClient, ownHome]);

  useEffect(
    () =>
      registerPaletteCommand({
        id: 'dashboard.refresh',
        labelKey: 'dashboard.paletteRefresh',
        labelNs: 'settings',
        run: () => void queryClient.invalidateQueries({ queryKey: ['dashboard'] }),
      }),
    [registerPaletteCommand, queryClient],
  );

  const nodesTruncated = (nodesQuery.data?.total ?? 0) > nodes.length;
  const routesTruncated = (routesQuery.data?.total ?? 0) > routes.length;

  const nodeError = isAdminView && nodesQuery.isError;
  const listError = routesQuery.isError || nodeError;
  const canDiagnose = isAdminView && canOpenPage('/diag', me, []);
  const needsIngress = (!design || studioHome) && alertsState === 'ready' && isAdminView && me?.role === 'super_admin'
    && routesQuery.data?.total === 0 && onlineCount > 0;
  const ingress = useQuery({
    queryKey: ['dashboard', 'online-ingress', me?.user_id, workspaceId,
      nodes.filter(node => node.status === 'online').map(node => node.id)],
    enabled: needsIngress,
    queryFn: () => findOnlineIngress(nodes),
    retry: false,
    refetchInterval: POLL_INTERVAL_MS,
  });
  const ingressGroupId = needsIngress && ingress.isSuccess && ingress.isFetchedAfterMount
    ? ingress.data ?? undefined : undefined;
  const onboarding = (!design || studioHome) && isAdminView && role === 'super_admin' && alertsState === 'ready' && routesQuery.data?.total === 0;
  const task: SetupTask = nodesQuery.data?.total === 0 ? 'node'
    : !onlineCount && !nodesTruncated ? 'offline'
    : ingressGroupId ? 'route' : ingress.isError ? 'groupError'
    : needsIngress && !ingress.isFetchedAfterMount ? 'checking' : 'group';
  const create = isAdminView ? '/routes?create=1'
    : workspaceId && capabilities?.includes('routes.create') && routes.length ? '/portal?create=1' : null;
  const refresh = () => void queryClient.invalidateQueries({ queryKey: ['dashboard'] });
  const query = bucket === 'day' ? cardsQuery : chartQuery;
  const rankingRows = useMemo(() => {
    const cutoff = cardsQuery.dataUpdatedAt - 30 * 86_400_000;
    return studioHome ? cardData?.nodeRows.filter(row => Date.parse(row.bucket_start) > cutoff) ?? [] : [];
  }, [cardData, cardsQuery.dataUpdatedAt, studioHome]);
  const chartUnavailable = listError && points.length === 0;

  if (otherHome && design && skin && skin !== 'studio') {
    const chartInvalid = chartError || chartRollupsFailed || routesQuery.isError;
    const chartWaiting = routesQuery.isPending || (routeIds.length > 0 && chartPending);
    const dailyNote = partialNote(cardData?.failedEntities ?? 0,
      (cardData?.truncatedNodes ?? 0) + (cardData?.truncatedRoutes ?? 0));
    return <>
      <DesignDashboard actions={design} skin={skin} nodes={nodes} routes={routes} segments={segments}
        daily={cardData} chart={chartData} period={period} setPeriod={setPeriod}
        asOf={Math.max(query.dataUpdatedAt, cardsQuery.dataUpdatedAt, nodesQuery.dataUpdatedAt, routesQuery.dataUpdatedAt)}
        chartState={chartInvalid ? 'error' : chartWaiting ? 'pending' : 'ready'}
        nodeState={nodeError ? 'error' : nodesQuery.isPending ? 'pending' : 'ready'}
        routeState={routesQuery.isError ? 'error' : routesQuery.isPending ? 'pending' : 'ready'}
        retry={refresh} />
      {(dailyNote || chartFootnote || nodesTruncated || routesTruncated || cardsQuery.isError) &&
        <p className="st-notice" role="status">
          {cardsQuery.isError ? t('dashboard.states.error') : dailyNote || chartFootnote}
          {nodesTruncated || routesTruncated ? t('dashboard.chart.partialList') : null}
        </p>}
      <AlertSummary state={alertsState} nodes={nodes} routes={routes} admin alertsOnly />
    </>;
  }
  if (studioHome) {
    const routeError = chartData && chartData.attemptedRoutes > 0 && chartData.failedRoutes === chartData.attemptedRoutes;
    const nodeRollupsFailed = cardData && cardData.attemptedNodes > 0 && cardData.failedNodes === cardData.attemptedNodes;
    return (
      <div className="st-overview">
        <StudioSummary rows={cardData?.routeRows ?? []} asOf={cardsQuery.dataUpdatedAt}
          traffic={allRoutesFailed ? 'error' : trafficState}
          nodes={nodes} nodeState={nodeError ? 'error' : nodesQuery.isPending ? 'pending' : 'ready'}
          ingressGroupId={ingressGroupId} active={activeCount} routeState={routesQuery.isError ? 'error' : routesQuery.isPending ? 'pending' : 'ready'} />
        {(cardsFootnote || nodesTruncated || routesTruncated) && <p className="st-notice" role="status">
          {cardsFootnote} {nodesTruncated || routesTruncated ? t('dashboard.chart.partialList') : null}
        </p>}
        <div className="st-analytics">
          <StudioTrend points={points} bucket={bucket} onBucketChange={setBucket}
            routeRows={chartData?.routeRows ?? []} asOf={query.dataUpdatedAt}
            loading={routesQuery.isPending || (routeIds.length > 0 && chartPending)}
            error={routesQuery.isError || chartError || !!routeError}
            onRetry={() => listError ? refresh() : void query.refetch()}
            footnote={partialNote(chartData?.failedRoutes ?? 0, chartData?.truncatedRoutes ?? 0)}
            admin onboarding={onboarding ? task : undefined} ingressGroupId={ingressGroupId}
            retryIngress={() => void ingress.refetch()}
            setup={!onlineCount && !nodesTruncated ? 'offline' : undefined} />
          <StudioRanking nodes={nodes} rows={rankingRows}
            pending={nodesQuery.isPending || cardsQuery.isPending}
            error={nodeError || cardsQuery.isError || !!nodeRollupsFailed}
            partial={nodesTruncated || !!cardData?.failedNodes || !!cardData?.truncatedNodes} />
        </div>
        <AlertSummary state={alertsState} nodes={nodes} routes={routes} admin alertsOnly />
      </div>
    );
  }

  const header = (
      <header className="rv-page-head">
        <div>
          <h1 className="rv-title">{t(trafficPage ? 'dashboard.studio.traffic' : 'dashboard.title')}</h1>
          <p className="sr-only">{t(isAdminView ? 'dashboard.subtitle' : 'dashboard.portalSubtitle')}</p>
        </div>
        <div className="ov-refresh">
          <span data-live={connected}>{t(connected ? 'dashboard.live' : 'dashboard.polling')}</span>
          <button type="button" onClick={refresh} className="rv-icon-btn" title={tCommon('actions.refresh')} disabled={refreshing} aria-label={tCommon('actions.refresh')}>
            <RefreshCw className={refreshing ? 'motion-safe:animate-spin' : ''} aria-hidden />
          </button>
          {!onboarding && create && alertsState === 'ready' && (
            <Link className="rv-btn rv-primary" to={create}><Plus aria-hidden />{tCommon('command.newRoute')}</Link>
          )}
        </div>
      </header>
  );

  const overview = (
    <>
      <div className="ov-stats" data-admin={isAdminView}>
        {isAdminView ? (
          <NodeSummary nodes={nodes} online={onlineCount} total={nodesQuery.data?.total ?? 0}
            pending={nodesQuery.isPending} error={nodesQuery.isError} />
        ) : (
          <section className="ov-fleet">
            <DashboardArt />
            <div className="ov-fleet-copy">
              <OverviewCard icon={CalendarDays} tone="cyan" title={t('dashboard.cards.traffic30d')} {...last30} />
            </div>
          </section>
        )}
        <div className="rv-card ov-metrics">
          <OverviewCard
            icon={Route} tone="teal"
            title={t('dashboard.cards.rulesActive')}
            value={routesQuery.isError ? '—' : routesQuery.isPending ? '…' : String(activeCount)}
            sub={routesQuery.isError ? t('dashboard.states.error') : routesQuery.isPending ? t('dashboard.states.loading')
              : routesTruncated ? t('dashboard.cards.pageScopedNote', { count: routes.length })
              : t('dashboard.cards.rulesActiveSub', { count: routesQuery.data?.total ?? 0 })}
          />
          <OverviewCard
            icon={ArrowLeftRight} tone="violet"
            title={t('dashboard.cards.trafficToday')}
            {...cardDisplay(hasTodaySample, totals.todayBilled, totals.todayWire)}
          />
          {isAdminView && (
            <OverviewCard
              icon={CalendarDays} tone="cyan"
              title={t('dashboard.cards.traffic30d')}
              {...last30}
            />
          )}
          <OverviewCard
            icon={Gauge} tone="amber"
            title={t('dashboard.cards.quotaRemaining')}
            value={quota ? formatBytes(quota.remaining, locale) : '—'}
            sub={grantsQuery.isError ? t('dashboard.states.error')
              : quota ? (workspaceId ? '' : t('dashboard.cards.quotaGlobal') + ' · ')
                + t('dashboard.cards.grantsCount', { count: grantsQuery.data?.items.length ?? 0 }) : undefined}
          />
        </div>
      </div>
      {cardsFootnote && <p className="text-xs text-warning" role="status">{cardsFootnote}</p>}

      <div className="ov-panels">
        <TrafficChart
          points={points}
          bucket={bucket}
          onBucketChange={setBucket}
          loading={chartPending || (points.length === 0 && alertsState === 'pending')}
          error={chartUnavailable || chartError || chartRollupsFailed}
          onRetry={() => listError ? refresh() : void query.refetch()}
          footnote={listError && !chartUnavailable
            ? [t('dashboard.chart.partialList'), chartFootnote].filter(Boolean).join(' ') : chartFootnote}
          admin={isAdminView}
          setup={isAdminView && !onlineCount && !nodesTruncated && !onboarding ? 'offline' : undefined}
        />
        <RuleSummary routes={routes} admin={isAdminView} pending={alertsState === 'pending'} error={routesQuery.isError || (nodeError && !routes.length)}
          truncated={routesTruncated} />
      </div>
      <div className="ov-detail">
        <AlertSummary state={alertsState} nodes={nodes} routes={routes} admin={isAdminView} />
        {canDiagnose && (segments.length ? <RttHeatmap segments={segments} nameById={nameById} /> :
          <Link className="rv-card ov-diagnose" to="/diag" state={{ viewMode }}>
            <Activity size={19} aria-hidden /> {t('dashboard.heatmap.diag')}
            <span>{t('dashboard.start.diagHint')}</span>
          </Link>)}
      </div>
      {isAdminView && nodes.length > 0 &&
        <details className="ov-usage" onToggle={e => setDetails(e.currentTarget.open)}>
          <summary>{t('dashboard.monthly.title')} <ChevronDown size={16} aria-hidden /></summary>
          {details && <NodeMonthlyTable />}
        </details>}
    </>
  );
  return (
    <div className="rv-page ov-page">
      {header}
      {onboarding ? <>
        <GettingStarted task={task} online={onlineCount} groupId={ingressGroupId} retry={() => void ingress.refetch()} />
        {nodes.length > 0 && (
          <details className="ov-usage">
            <summary>{t('dashboard.setup.metrics')} <ChevronDown size={16} aria-hidden /></summary>
            <div className="ov-fold">{overview}</div>
          </details>
        )}
      </> : overview}
    </div>
  );
}
