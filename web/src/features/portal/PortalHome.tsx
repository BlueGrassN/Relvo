import { useInRouterContext, useSearchParams } from 'react-router';
import { NetworkIllustration } from '../dashboard/NetworkIllustration';
import { ChevronDown, Search, Waypoints } from 'lucide-react';
import { QuotaJump } from '../routes/QuotaJump';
import { CopyNotice, RuleState, RuleTraffic } from '../routes/RuleDisplay';
import './portal.css';
import { useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { usePanelEvents } from '@/app/PanelEvents';
import { useSession } from '@/features/auth/useSession';
import { PortalAnnouncements } from './PortalAnnouncements';
import { PortalQuota } from './PortalQuota';
import { useMemberIngress, usePortalRoutes } from './usePortalRoutes';
import { PersonalRouteContext } from './personalRoutes';
import { managedTerms } from '../routes/quotaLifecycle';
import { usePortalQuota } from './usePortalQuota';
import { PortalSyncHistory, createPortalSyncHistory } from './PortalSyncHistory';
import { isPortalSessionCurrent, portalReadKeys, subscribePortalRefresh } from './portalEvents';
import { RouteWizard, useRouteGroups } from '../routes/RouteWizard';
import { listenPorts } from '../routes/billing';
import { routeDisplayAddress, routePortTableAddress } from '../routes/routeForm';
import { localizedError } from '../routes/routeErrors';
import { useCopyFeedback } from '../routes/copyFeedback';
import {
  fetchAllGroupMembers,
  listNodes,
  type RouteResponse,
} from '../routes/routesApi';

const MAX_PAGE = 0xffff_ffff; // PageQuery.page is a u32.
const secondaryButton = 'rv-btn';

function downloadPortTable(rows: RouteResponse[], addresses: Map<string, string | null>): void {
  const lines = rows.map((r) => {
    const addr = addresses.get(r.id) ?? '';
    const port = listenPorts(r);
    return [r.remark, addr, port, r.protocol, r.lifecycle_state].join('\t');
  });
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'relvo-ports.txt';
  a.click();
  URL.revokeObjectURL(url);
}

function OpenFromOverview({ start }: { start: () => void }) {
  const [query, setQuery] = useSearchParams();
  const handled = useRef(false);
  useEffect(() => {
    if (query.get('create') !== '1') {
      handled.current = false;
      return;
    }
    if (handled.current) return;
    handled.current = true;
    const next = new URLSearchParams(query);
    next.delete('create');
    setQuery(next, { replace: true });
    start();
  }, [query, setQuery, start]);
  return null;
}

/**
 * The portal shows only routes in the session tenant's workspace.
 * It offers a simplified creation wizard, balance and usage from quota
 * data, batch address copying (GeoDNS group address first) and port
 * table export.
 * Hops/weights/guard internals are never shown here.
 * Only signed-in workspace members get the pinned notice summary.
 */
export function PortalHome() {
  const { t, i18n } = useTranslation('routes');
  const { t: tb } = useTranslation('billing');
  const session = useSession();
  const PersonalRoute = useContext(PersonalRouteContext);
  const routed = useInRouterContext();
  const { me, status } = session;
  const { subscribe } = usePanelEvents();
  const queryClient = useQueryClient();
  const userId = me?.user_id;
  const workspaceId = me?.tenant_id ?? undefined;
  const inventory = status === 'authenticated' && session.error == null && me?.role === 'super_admin' && !!userId && !!workspaceId;
  const canCreate = session.error == null && session.capabilities.includes('routes.create');
  const scope = useMemo(() => status === 'authenticated' && userId && workspaceId
    ? { userId, workspaceId, inventory } : null, [status, userId, workspaceId, inventory]);
  const [routeSelection, setRouteSelection] = useState<{
    scope: NonNullable<typeof scope>; page: number; q: string; draft: string;
  } | null>(null);
  const [receipt, setReceipt] = useState<{ scope: typeof scope; label: string } | null>(null);
  const [creating, setCreating] = useState<{ scope: NonNullable<typeof scope>; page: number } | null>(null);
  // A new identity gets a new scope even on return to the same account.
  // Neither an old page nor a draft should become a read for this scope.
  const { page = 1, q = '', draft = '' } = routeSelection && routeSelection.scope === scope
    ? routeSelection : {};
  const view = useMemo(() => ({
    scope, key: portalReadKeys.routes(scope?.workspaceId, scope?.userId, page, q),
  }), [scope, page, q]);
  const { grants, policies } = usePortalQuota(scope);
  const grantView = grants.view;
  const committedView = useRef<{ routes: typeof view; grants: typeof grantView } | null>({ routes: view, grants: grantView });
  useLayoutEffect(() => { committedView.current = { routes: view, grants: grantView }; }, [view, grantView]);
  useLayoutEffect(() => () => { committedView.current = null; }, []);
  const ownsView = () => committedView.current?.routes === view && scope !== null
    && isPortalSessionCurrent(queryClient, scope.userId, scope.workspaceId);

  // A late write from another view must neither report success here
  // nor start a clipboard fallback.
  const viewScope = scope ? JSON.stringify(view.key) : undefined;
  const { copyAddress, copyMessage } = useCopyFeedback(session, viewScope);
  const [syncHistory] = useState(createPortalSyncHistory);
  const selection = useSyncExternalStore(syncHistory.subscribe, syncHistory.getSnapshot, syncHistory.getSnapshot);
  const historyId = useId();
  const searchId = useId();

  const refreshes = useRef<ReturnType<typeof subscribePortalRefresh> | null>(null);
  // Dispose the previous session during commit, but keep one event batch
  // across page and search changes so pending grant refreshes are not lost.
  useLayoutEffect(() => {
    if (status !== 'authenticated' || !userId || !workspaceId) return;
    const subscription = subscribePortalRefresh({
      queryClient, subscribe, userId, workspaceId,
      getView: (read) => {
        const current = committedView.current?.[read];
        return current?.scope?.userId === userId && current.scope.workspaceId === workspaceId ? current : null;
      },
    });
    refreshes.current = subscription;
    return () => {
      refreshes.current = null;
      subscription.stop();
    };
  }, [status, userId, workspaceId, subscribe, queryClient]);

  const { query: routesQuery, data, listError } = usePortalRoutes(scope, page, q);
  const picker = canCreate && !inventory && creating?.scope === scope ? creating : null;
  const ingress = useMemberIngress(picker?.scope ?? null, picker?.page ?? 1, grants.pager.page, (next) => {
    if (!picker || !ownsView()) return;
    setCreating(current => current === picker ? { ...picker, page: next } : current);
  });
  const { query: groupsQuery, previewAllowed } = useRouteGroups(session, workspaceId, inventory);
  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: () => listNodes(), enabled: inventory });

  // A disabled query can still expose another viewer's cached inventory.
  const groups = useMemo(() => inventory && groupsQuery.isSuccess ? groupsQuery.data.items : [],
    [inventory, groupsQuery.isSuccess, groupsQuery.data]);
  const membersQuery = useQuery({
    queryKey: ['group-members', groups.map((g) => g.id).join(',')],
    queryFn: () => fetchAllGroupMembers(groups),
    enabled: groups.length > 0,
  });
  const nodes = useMemo(() => inventory && nodesQuery.isSuccess ? nodesQuery.data.items : [],
    [inventory, nodesQuery.isSuccess, nodesQuery.data]);
  const lastPage = data ? Math.max(1, Math.min(MAX_PAGE, Math.ceil(data.total / data.per_page))) : 1;
  const rows = useMemo(() => {
    if (!data || page > lastPage) return [];
    const ownRows = data.items.filter((row) => row?.workspace_id === workspaceId);
    // Count and rows are separate server reads. Don't use an inconsistent
    // page that has more visible rows than the available total allows.
    return (page - 1) * data.per_page + ownRows.length <= data.total ? ownRows : [];
  }, [data, lastPage, page, workspaceId]);
  const unavailable = data !== null && (page > lastPage
    || (rows.length === 0 && (data.total > 0 || data.items.length > 0)));
  const wholeWorkspace = !q && data !== null && !unavailable && page === 1 && data.total <= data.per_page
    && data.total === data.items.length && data.items.length === rows.length;
  const listReady = data !== null && !unavailable && rows.length > 0;
  const addresses = useMemo(
    () => new Map(rows.map((r) => [r.id, routeDisplayAddress(r, groups, nodes)])),
    [rows, groups, nodes],
  );

  const historyScope = listReady ? viewScope ?? null : null;
  const visibleHistory = selection && selection.scope === historyScope
    && rows.some((r) => r.id === selection.routeId && r.workspace_id === workspaceId)
    ? selection
    : null;
  // Hide immediately on a scope/row change and drop the exact old request
  // so going back to the same workspace or rule still requires a new click.
  const discardedRequest = selection && !visibleHistory ? selection.requestId : null;
  useLayoutEffect(() => {
    if (discardedRequest) syncHistory.close(discardedRequest);
  }, [discardedRequest, syncHistory]);

  if (!scope) {
    return (
      <div className="rv-page rt-page">
        <h1 className="rv-title">{t('portal.title')}</h1>
        <p role="status" className="rv-card rv-empty">
          {t('portal.noWorkspace')}
        </p>
      </div>
    );
  }

  const emptyWorkspace = wholeWorkspace && !rows.length;
  const hasPlan = grants.kind === 'ready' && grants.items.some(grant => managedTerms(grant));
  const personal = !canCreate && !session.error && me?.role === 'user' && PersonalRoute
    && (hasPlan || (emptyWorkspace && (grants.kind === 'empty' || grants.kind === 'ready')));
  const onSaved = (rule: RouteResponse) => {
    const current = committedView.current;
    if (!current || current.routes.scope !== scope
      || !isPortalSessionCurrent(queryClient, scope.userId, scope.workspaceId)) return;
    setCreating(null);
    if (rule?.workspace_id === scope.workspaceId) setReceipt({ scope, label: rule.remark || listenPorts(rule) });
    refreshes.current?.refresh('routes', current.routes);
    refreshes.current?.refresh('grants', current.grants);
  };
  const mayStart = canCreate && (inventory || !emptyWorkspace);
  const start = () => {
    if (!ownsView() || !mayStart) return;
    setReceipt(null);
    setCreating({ scope, page: 1 });
  };
  const complete = rows.every(rule => {
    const address = addresses.get(rule.id);
    return address && !address.startsWith(':');
  });
  const copyKey = !complete ? wholeWorkspace ? 'portal.copyPorts' : 'portal.pagination.copyPorts'
    : wholeWorkspace ? 'actions.copyAllAddresses' : 'portal.pagination.copyPage';
  const copyPage = () => {
    if (!listReady || !ownsView()) return;
    const values = rows.map(rule => complete ? addresses.get(rule.id)
      : rule.listen_port_start > 0 ? listenPorts(rule) : null);
    copyAddress(values.filter(Boolean).join('\n'));
  };
  const selectRouteView = (next: number, term: string, input = draft) => {
    if (next < 1 || next > MAX_PAGE || !ownsView()) return;
    if (next === page && term === q && input === draft) return;
    if (next !== page || term !== q) {
      const open = syncHistory.getSnapshot();
      if (open) syncHistory.close(open.requestId);
    }
    setRouteSelection({ scope, page: next, q: term, draft: input });
  };
  const goToPage = (next: number) => selectRouteView(next, q);
  const previousPage = unavailable ? Math.min(page - 1, lastPage) : page - 1;
  const number = new Intl.NumberFormat(i18n.resolvedLanguage ?? i18n.language);
  const pageNumber = number.format(page);
  const resultMessages = q ? 'portal.search' : 'portal.pagination';

  return (
    <div className="rv-page rt-page">
      {receipt?.scope === scope && <p className="rv-card p-4 text-sm" role="status">
        {t('portal.created', { label: receipt.label })}
      </p>}
      <div className="rv-page-head">
        <h1 className="rv-title">{t('portal.title')}</h1>
        <div className="rt-actions">
          <QuotaJump className="rv-btn pt-quota-link" target="portal-balance" label={tb('title')} />
          {routed && canCreate && data && <OpenFromOverview start={start} />}
          {mayStart && <button type="button" className="rv-btn rv-primary rt-plus"
            onClick={start}>{t('actions.create')}</button>}
        </div>
      </div>
      {copyMessage ? <CopyNotice key={copyMessage} message={copyMessage} /> : null}
      {personal && PersonalRoute && (
        <PersonalRoute key={JSON.stringify([scope.userId, scope.workspaceId])} userId={scope.userId}
          workspaceId={scope.workspaceId} hasPlan={hasPlan} onSaved={onSaved} />
      )}
      <PortalAnnouncements userId={scope.userId} workspaceId={scope.workspaceId} />

      <div className="pt-layout">
        <section aria-label={t('portal.myRoutes')} className="rv-card pt-rules">
          <div className="pt-toolbar" hidden={emptyWorkspace || (listError && !q)}>
            <form role="search" aria-label={t('portal.search.label')} className="pt-search"
              onSubmit={(event) => {
                event.preventDefault();
                const term = draft.trim();
                selectRouteView(1, term, term);
              }}>
              <label htmlFor={searchId} className="sr-only">{t('portal.search.label')}</label>
              <div className="flex flex-wrap gap-2">
                <div className="rv-input-icon">
                  <Search aria-hidden />
                  <input id={searchId} type="search" value={draft} aria-describedby={searchId + '-hint'}
                    className="rv-field" placeholder={t('portal.find')}
                    onChange={(event) => selectRouteView(page, q, event.currentTarget.value)} />
                </div>
                <button type="submit" className={secondaryButton}>{t('portal.search.submit')}</button>
                <button type="button" className="rv-btn pt-clear" disabled={!draft && !q}
                  onClick={() => selectRouteView(1, '', '')}>{t('portal.search.clear')}</button>
              </div>
              <p id={searchId + '-hint'} className="sr-only">{t('portal.search.hint')}</p>
            </form>
            <details className="pt-bulk" onKeyDown={event => {
              if (event.key !== 'Escape') return;
              event.currentTarget.open = false;
              event.currentTarget.querySelector('summary')?.focus();
            }} onBlur={event => {
              if (!event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false;
            }} onClick={event => {
              if ((event.target as HTMLElement).closest('button')) event.currentTarget.open = false;
            }}>
              <summary className="rv-btn">{t('portal.multiple')}<ChevronDown size={14} aria-hidden /></summary>
              <div className="rt-actions">
                <button type="button" className={secondaryButton} disabled={!listReady} onClick={copyPage}>
                  {t(copyKey)}
                </button>
                <button type="button" className={secondaryButton} disabled={!listReady}
                  onClick={() => {
                    if (!listReady || !ownsView()) return;
                    const portTableAddresses = new Map(rows.map((r) => [r.id, routePortTableAddress(r, groups, nodes)]));
                    downloadPortTable(rows, portTableAddresses);
                  }}>
                  {t(wholeWorkspace ? 'portal.exportPorts' : 'portal.pagination.exportPage')}
                </button>
              </div>
            </details>
          </div>
          {q ? <p className="text-xs text-muted-foreground">{t('portal.search.applied')} <bdi className="break-all">{q}</bdi></p> : null}
          {!data && !listError ? (
            <p role="status" className="text-xs text-muted-foreground">{t(resultMessages + '.loading', { page: pageNumber })}</p>
          ) : null}
          {listError ? (
            <p role="alert" className="text-sm text-danger">
              {q ? t('portal.search.error') + ' ' : ''}{localizedError(routesQuery.error, t)}
            </p>
          ) : null}
          {data && !unavailable && data.total === 0 ? (
            <div className="rv-empty pt-empty">
              {!q && <NetworkIllustration />}
              {(q || !personal || hasPlan) && (
                <h2>{t(q ? 'portal.search.empty' : personal || (inventory && canCreate) ? 'portal.empty' : 'portal.askAdmin')}</h2>
              )}
            </div>
          ) : null}
          {data ? (
            <p role="status" hidden={!unavailable && lastPage === 1 && !q} className="text-sm text-muted-foreground">
              {t(resultMessages + (unavailable ? '.unavailable' : '.summary'), {
                page: pageNumber, pages: number.format(lastPage), total: number.format(data.total),
              })}
            </p>
          ) : null}
          <ul className="pt-rule-list">
            {rows.map((r) => {
              const addr = addresses.get(r.id);
              const portOnly = !addr || addr.startsWith(':');
              const canShowHistory = historyScope !== null && r.workspace_id === workspaceId;
              const openHistory = canShowHistory && visibleHistory?.routeId === r.id ? visibleHistory : null;
              return (
                <li key={r.id} className="pt-rule">
                  <div className="pt-rule-head">
                    <div className="rt-name">
                      <span className="rt-icon" data-protocol={r.protocol}><Waypoints size={18} aria-hidden /></span>
                      <div>
                        <span className="font-semibold">{r.remark || r.id.slice(0, 8)}</span>
                        <p className="text-xs text-muted-foreground">{t(`protocol.${r.protocol}`)}</p>
                      </div>
                    </div>
                    <RuleState rule={r} />
                  </div>
                  <div>
                    <div className="pt-address">
                      <code>{!addr ? t('portal.pendingPort') : portOnly ? listenPorts(r) : addr}</code>
                      <button type="button" className="rv-btn" disabled={!addr}
                        onClick={() => { if (ownsView()) copyAddress(portOnly ? listenPorts(r) : addr); }}>
                        {t(portOnly ? 'portal.copyPort' : 'actions.copyAddress')}
                      </button>
                    </div>
                    {portOnly && addr && <p className="mt-1 text-xs text-muted-foreground">{t('portal.noAddress')}</p>}
                  </div>
                  <div className="pt-rule-actions">
                    <RuleTraffic rule={r} fullDate />
                    {canShowHistory ? (
                      <button type="button" aria-label={t('portal.syncHistory.toggleFor', { rule: r.remark || r.id.slice(0, 8) })}
                        aria-expanded={Boolean(openHistory)} aria-controls={openHistory ? historyId : undefined}
                        className="rv-btn pt-history-toggle"
                        onClick={() => { if (ownsView()) syncHistory.toggle(historyScope, r.id); }}>
                        {t('portal.syncHistory.title')}
                      </button>
                    ) : null}
                  </div>
                  {openHistory ? (
                    <PortalSyncHistory id={historyId} snapshot={openHistory.snapshot}
                      onRefresh={() => { if (ownsView()) syncHistory.refresh(openHistory.requestId); }} />
                  ) : null}
                </li>
              );
            })}
          </ul>
          <nav hidden={!listError && !unavailable && page === 1 && lastPage === 1} aria-label={t('portal.pagination.label')} className="flex flex-wrap gap-2">
            <button type="button" className={secondaryButton} disabled={page === 1} onClick={() => goToPage(previousPage)}>
              {t(unavailable && page > 1 ? 'portal.pagination.backToPage' : 'portal.pagination.previous', {
                page: number.format(previousPage),
              })}
            </button>
            <button type="button" className={secondaryButton} disabled={!data || unavailable || page >= lastPage}
              onClick={() => { if (data && !unavailable && page < lastPage) goToPage(page + 1); }}>
              {t('portal.pagination.next')}
            </button>
            {listError && page > 2 ? (
              <button type="button" className={secondaryButton} onClick={() => goToPage(1)}>{t('portal.pagination.first')}</button>
            ) : null}
            {listError || unavailable ? (
              <button type="button" className={secondaryButton} disabled={routesQuery.isFetching}
                onClick={() => { if (ownsView() && !routesQuery.isFetching) void routesQuery.refetch(); }}>
                {t('portal.pagination.retry')}
              </button>
            ) : null}
          </nav>
        </section>
        <PortalQuota
          key={JSON.stringify([scope.userId, scope.workspaceId])}
          grants={grants}
          policies={policies}
        />
      </div>

      {canCreate && creating?.scope === scope ? (
        <RouteWizard
          variant="portal"
          workspaceId={scope.workspaceId}
          groups={groups}
          showGroupAddress={previewAllowed}
          memberIngress={ingress}
          loadingGroups={inventory && groupsQuery.isFetching}
          retryGroups={inventory && groupsQuery.isError ? () => void groupsQuery.refetch() : undefined}
          groupMembers={groups.length && membersQuery.isSuccess ? membersQuery.data : []}
          nodes={nodes}
          onClose={() => setCreating(null)}
          onSaved={onSaved}
        />
      ) : null}
    </div>
  );
}
