import { Link, useInRouterContext, useLocation, useNavigate } from 'react-router';
import { GroupStart } from './IngressChoice';
import type { ReactNode } from 'react';
import type { SetupTask } from './workspace/receipt';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { FileUp, Layers, WalletCards, X } from 'lucide-react';
import { RuleList } from './RuleList';
import { ruleManagement } from './routeAccess';
import { CopyNotice } from './RuleDisplay';
import { PathManagerButton, type PathInventory, type PathSelection } from './paths';
import { useConsoleGroups } from './console/useConsoleGroups';
import { AddressSetup, RuleAddress } from './console/RuleSummary';
import { clientAddress, reuseDraft, type ReuseDraft } from './console/routing';
import { useOperatorDraft, useOperatorScope } from './console/useOperatorScope';
import { canOpenPage } from '../../app/pageAccess';
import { usePanelEvents } from '@/app/PanelEvents';
import { ringLogActor } from '../nodes/diag/ringLog';
import { useShellContext } from '@/app/shellContext';
import { useRoutePathOptions, useRouteTransports, useRouteWizardSlots } from '@/app/plugins';
import { useSession } from '@/features/auth/useSession';
import { BatchBar } from './BatchBar';
import { BatchCreate } from './BatchCreate';
import { invalidateQuota } from './quotaLifecycle';
import { AdminQuotaSection } from './QuotaViews';
import { RouteDetailDrawer } from './RouteDetailDrawer';
import { RouteWizard } from './RouteWizard';
import { localizedError } from './routeErrors';
import { useCopyFeedback } from './copyFeedback';
import { useRouteIngressMembers } from './routeIngressPin';
import {
  listRouteNodes,
  listRoutes,
  type RouteFilters,
  type RouteResponse,
} from './routesApi';

export interface RoutesPageProps {
  /** Workspace override; defaults to the session tenant. */
  workspaceId?: string;
  setup?: { task: SetupTask; banner: ReactNode; current: () => boolean };
  /** Includes selected rules on other pages. */
  onSelectionChange?: (ids: readonly string[]) => void;
}

const maxBatchRoutes = 500; // MAX_BATCH_OP_ROUTES in dto/ops.rs

interface NewRule {
  group?: string;
  node?: string;
  startPath?: PathSelection;
  reuseRoute?: RouteResponse;
}

function RuleShortcut({ ready, show, search }: { ready: boolean; show: (id: string) => void; search: (q: string) => void }) {
  const location = useLocation();
  const navigate = useNavigate();
  const id = location.state?.detailId;
  const q = location.state?.ruleSearch;
  useEffect(() => {
    if (ready && typeof id === 'string' && /^[a-f0-9-]{36}$/i.test(id)) {
      show(id);
    } else if (ready && typeof q === 'string' && q.trim()) {
      search(q);
    } else {
      return;
    }
    void navigate(location.pathname + location.search, { replace: true, state: null });
  }, [location, navigate, id, q, show, search, ready]);
  return null;
}

function QuotaTools(props: Parameters<typeof AdminQuotaSection>[0]) {
  const { t } = useTranslation('billing');
  const [expanded, setExpanded] = useState(props.openGrant === true);
  return (
    <details className="rv-card rt-quota-tools" open={expanded} onToggle={event => setExpanded(event.currentTarget.open)}>
      <summary><WalletCards size={17} aria-hidden />{t('title')}</summary>
      {expanded && <AdminQuotaSection {...props} />}
    </details>
  );
}

export function RoutesPage({ workspaceId: workspaceProp, onSelectionChange, setup }: RoutesPageProps) {
  const { t } = useTranslation('routes');
  const session = useSession();
  const { me } = session;
  const workspaceId = workspaceProp ?? me?.tenant_id ?? undefined;
  // Import starts in the signed-in account's workspace. A one-off setup
  // for another account must stay in the workspace named in its banner.
  const canImport = !setup && (!workspaceProp || workspaceProp === me?.tenant_id) && canOpenPage('/import', me, []);
  const scope = useOperatorScope(session, workspaceId);
  const userId = scope.authorized ? me?.user_id : undefined;
  const queryClient = useQueryClient();
  const { registerPaletteCommand } = useShellContext();
  const wizardSlots = useRouteWizardSlots();
  const { subscribe } = usePanelEvents();

  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState<RouteFilters>({});
  const [perPage, setPerPage] = useState(25);
  const [qInput, setQInput] = useState('');
  const [q, setQ] = useState('');
  const searchRules = useCallback((term: string) => { setQInput(term); setQ(term); setPage(1); setFilters({}); }, []);
  const [picked, setSelected] = useOperatorDraft<{ ids: ReadonlySet<string>; labels: Record<string, string> }>(scope);
  const [limitReached, setLimitReached] = useOperatorDraft<boolean>(scope);
  const routed = useInRouterContext();
  const [saved, setSaved] = useOperatorDraft<RouteResponse>(scope);
  const [wizard, setWizard] = useOperatorDraft<NewRule & {
    key: number; initial: RouteResponse | null;
  }>(scope, setup?.task === 'rule' ? { key: 0, initial: null } : undefined);
  const wizardSequence = useRef(0);
  const openWizard = useCallback((initial: RouteResponse | null, draft?: NewRule) => {
    setSaved(null);
    setWizard({ key: ++wizardSequence.current, initial, ...draft });
  }, [setSaved, setWizard]);
  const closeWizard = () => {
    if (wizardSequence.current === wizard?.key) setWizard(null);
  };
  const [batchOpen, setBatchOpen] = useOperatorDraft<boolean>(scope);
  const [detailId, setDetailId] = useOperatorDraft<string>(scope);
  const { copyAddress, copyMessage } = useCopyFeedback(session, workspaceId);

  useEffect(() => {
    const id = window.setTimeout(() => { setQ(qInput); setPage(1); }, 300);
    return () => window.clearTimeout(id);
  }, [qInput]);

  useEffect(() => subscribe((event) => {
    if (event.type === 'route.rate') return;
    if (event.type === 'quota.policy_changed') invalidateQuota(queryClient, 'policy');
    if (event.type === 'quota.grant_changed') invalidateQuota(queryClient, 'grant');
    if (event.type.startsWith('route.') || event.type.startsWith('quota')) {
      void queryClient.invalidateQueries({ queryKey: ['routes'] });
    }
  }), [subscribe, queryClient]);

  const routesQuery = useQuery({
    queryKey: ['routes', workspaceId, page, perPage, q, scope.key, filters],
    enabled: scope.authorized,
    // N4: server list ignores PageQuery.sort (fixed sort_order,id) — no sort affordance.
    queryFn: ({ signal }) => listRoutes({ workspace_id: workspaceId, page, per_page: perPage, q: q || undefined, ...filters }, signal),
  });
  const { groups, verifiedGroups, groupsQueryFn, previewAllowed, loadingGroups, retryGroups } =
    useConsoleGroups(scope, session, workspaceId);
  const nodesQuery = useQuery({
    queryKey: ['nodes', 'routes', scope.key], enabled: scope.authorized,
    queryFn: ({ signal }) => listRouteNodes(signal),
  });

  const nodes = useMemo(() => scope.authorized && nodesQuery.isSuccess && !nodesQuery.isPlaceholderData
    ? nodesQuery.data.items : [], [scope, nodesQuery.data, nodesQuery.isSuccess, nodesQuery.isPlaceholderData]);
  const { members: groupMembers, pinOutsideGroup, pending, failed } = useRouteIngressMembers(verifiedGroups, session, workspaceId);
  const waiting = pending || loadingGroups || nodesQuery.isFetching;
  const { isError: nodeError, refetch: refetchNodes } = nodesQuery;
  const refresh = useCallback(() => {
    if (nodeError) void refetchNodes();
    if (retryGroups) retryGroups();
    else if (!previewAllowed) void queryClient.invalidateQueries({ queryKey: ['node-groups'] });
    if (failed) void queryClient.invalidateQueries({ queryKey: ['group-members'] });
  }, [nodeError, refetchNodes, retryGroups, previewAllowed, failed, queryClient]);
  const retry = failed || retryGroups || nodeError || (!waiting && !previewAllowed) ? refresh : undefined;
  const transports = useRouteTransports();
  const { pathEditor, maxHops } = useRoutePathOptions();
  const inventory = useMemo<PathInventory>(() => ({
    transports, pathEditor, maxHops,
    groups: verifiedGroups, nodes, members: groupMembers, userId, pending: waiting, retry,
  }), [verifiedGroups, nodes, groupMembers, userId, waiting, retry, transports, pathEditor, maxHops]);
  const rows = useMemo(() => scope.authorized && routesQuery.isSuccess && !routesQuery.isPlaceholderData
    ? routesQuery.data.items.filter(row => !workspaceId || row.workspace_id === workspaceId) : [],
    [routesQuery.isSuccess, routesQuery.isPlaceholderData, routesQuery.data, scope, workspaceId]);
  const selected = useMemo(() => {
    const ids = new Set(picked?.ids);
    if (ids.size) for (const row of rows) if (ruleManagement(row)) ids.delete(row.id);
    return ids;
  }, [picked, rows]);
  useEffect(() => {
    if (!picked || selected.size === picked.ids.size) return;
    const labels = Object.fromEntries([...selected].map(id => [id, picked.labels[id] ?? id]));
    setSelected({ ids: selected, labels });
    onSelectionChange?.([...selected]);
  }, [picked, selected, setSelected, onSelectionChange]);
  const reuse = useMemo(() => {
    const drafts = new Map<string, ReuseDraft>();
    if (!routesQuery.isFetching && !nodesQuery.isFetching) {
      for (const row of rows) {
        const draft = reuseDraft(row, workspaceId, inventory);
        if (draft) drafts.set(row.id, draft);
      }
    }
    return drafts;
  }, [rows, workspaceId, inventory, routesQuery.isFetching, nodesQuery.isFetching]);

  // Palette seam: create command + first-page entity commands (keywords carry port/remark/target).
  useEffect(() => {
    if (!scope.authorized) return;
    return registerPaletteCommand({
      id: 'routes.create',
      labelKey: 'actions.create',
      labelNs: 'routes',
      run: () => openWizard(null),
    });
  }, [registerPaletteCommand, openWizard, scope]);
  useEffect(() => {
    const unregisters = rows.map((r) => registerPaletteCommand({
      id: `routes.open.${r.id}`,
      label: r.remark || r.id.slice(0, 8),
      keywords: [String(r.listen_port_start), r.matcher_value, ...r.targets.map((tg) => `${tg.host}:${tg.port}`)],
      run: () => setDetailId(r.id),
    }));
    return () => unregisters.forEach((u) => u());
  }, [registerPaletteCommand, rows, setDetailId]);

  if (!scope.authorized) {
    if (session.status !== 'authenticated' || session.error != null || !workspaceId || workspaceId !== me?.tenant_id) return null;
    return <div className="rv-page rt-page">
      <h1 className="rv-title">{t('title')}</h1>
      <AdminQuotaSection session={session} workspaceId={workspaceId} />
    </div>;
  }
  const labelFor = (row: RouteResponse) => row.remark || row.external_ref || t('list.portName', { port: row.listen_port_start });
  const selectionLabels = { ...picked?.labels };
  for (const row of rows) if (selected.has(row.id)) selectionLabels[row.id] = labelFor(row);
  const handleSelection = (next: ReadonlySet<string>) => {
    setLimitReached(next.size > maxBatchRoutes);
    if (next.size > maxBatchRoutes) return;
    const labels = Object.fromEntries([...next].map(id => [id, selectionLabels[id] ?? id]));
    for (const row of rows) if (next.has(row.id)) labels[row.id] = labelFor(row);
    setSelected({ ids: next, labels });
    onSelectionChange?.([...next]);
  };

  const clearSelection = () => handleSelection(new Set());


  return (
    <div className="rv-page rt-page">
      {setup?.banner}
      <div className="rv-page-head">
        <h1 className="rv-title">{t('title')}</h1>
        <div className="rt-actions">
          <PathManagerButton key={scope.key} inventory={inventory} workspaceId={workspaceId}
            onUse={path => openWizard(null, { startPath: path })} />
          {routed && canImport && (
            <Link className="rv-btn" to="/import"><FileUp aria-hidden />{t('common:nav.import')}</Link>
          )}
          {workspaceId ? (
            <button type="button" className="rv-btn" onClick={() => setBatchOpen(true)}>
              <Layers aria-hidden />{t('batch.title')}
            </button>
          ) : null}
          <button type="button" className="rv-btn rv-primary rt-plus" onClick={() => openWizard(null)}>
            {t('actions.create')}
          </button>
        </div>
      </div>
      {retry && <div role="alert" className="rt-error flex flex-wrap items-center gap-2">
        {t('console:inventory')}
        <button type="button" className="rv-btn" onClick={retry}>{t('drawer.retry')}</button>
      </div>}
      {copyMessage ? <CopyNotice key={copyMessage} message={copyMessage} /> : null}

      {routed && !setup && <RuleShortcut ready={scope.authorized} show={setDetailId} search={searchRules} />}
      {routed && !wizard && !setup && <GroupStart inventory={inventory} ready={previewAllowed || !!retryGroups}
        start={(group, node) => openWizard(null, { group, node })} />}
      {saved && <div className="rv-card rt-saved flex flex-wrap items-center gap-3 p-4 rv-enter">
        <p role="status" className="flex-1 text-sm">{t('drawer.savedRule', { label: saved.remark || t('list.portName', { port: saved.listen_port_start }) })}</p>
        <RuleAddress rule={saved} groups={verifiedGroups} nodes={nodes} onCopy={copyAddress} />
        <button type="button" className="rv-btn" onClick={() => { setDetailId(saved.id); setSaved(null); }}>
          {t('drawer.checkStatus')}
        </button>
        <button type="button" className="rv-icon-btn" aria-label={t('common:actions.close')} onClick={() => setSaved(null)}><X aria-hidden /></button>
        {!waiting && !clientAddress(saved, verifiedGroups, nodes) && <div className="basis-full"><AddressSetup rule={saved} /></div>}
      </div>}
      {limitReached && <p role="alert" className="rt-error">{t('status:batch.selectionLimit', { max: maxBatchRoutes })}</p>}
      <BatchBar key={scope.key} inventory={inventory}
        workspaceId={workspaceId}
        selectedIds={[...selected]}
        labels={selectionLabels}
        onClearSelection={clearSelection}
        groupsQueryFn={groupsQueryFn}
      />

      <RuleList rows={rows} groups={verifiedGroups} nodes={nodes} onCopy={copyAddress}
        reuse={reuse} onReuse={draft => openWizard(null, draft)}
        onCreate={() => openWizard(null)}
        onEdit={openWizard} onOpen={setDetailId} selection={selected} select={handleSelection}
        filters={filters} onFilter={(next) => { setFilters(next); setPage(1); }}
        search={qInput} onSearch={setQInput} pagination={{
          page: routesQuery.data?.page ?? page,
          perPage: routesQuery.data?.per_page ?? perPage,
          total: routesQuery.data?.total ?? 0,
          onPageChange: setPage,
          onPerPageChange: (n) => { setPerPage(n); setPage(1); },
        }}
        loading={routesQuery.isPending} retry={() => void routesQuery.refetch()}
        error={routesQuery.isError ? localizedError(routesQuery.error, t) : undefined} />

      <QuotaTools key={JSON.stringify([scope.key, setup?.task])}
        session={session} workspaceId={workspaceId} openGrant={setup?.task === 'grant'} />

      {detailId ? (
        <RouteDetailDrawer
          key={detailId}
          routeId={detailId}
          actor={me?.role === 'super_admin' ? ringLogActor(me) : null}
          canDiagnose={canOpenPage('/diag', me, [])}
          nodes={nodesQuery.isSuccess ? nodes : []}
          groups={previewAllowed ? groups : []}
          onClose={() => setDetailId(null)}
          onEdit={openWizard}
        />
      ) : null}
      {wizard ? (
        <RouteWizard
          pathInventory={inventory}
          workspaceGuard={setup?.current}
          {...{ userId, startPath: wizard.startPath, reuseRoute: wizard.reuseRoute }}
          key={wizard.key}
          variant="admin"
          initial={wizard.initial}
          startGroupId={wizard.group}
          startNodeId={wizard.node}
          loadingGroups={loadingGroups}
          retryGroups={retryGroups}
          workspaceId={workspaceId}
          groups={groups}
          showGroupAddress={previewAllowed}
          groupMembers={groupMembers}
          pinOutsideGroup={pinOutsideGroup}
          nodes={nodes}
          slots={wizardSlots}
          onClose={closeWizard}
          onSaved={(rule) => {
            closeWizard();
            if (!detailId && rule?.id && rule.workspace_id === workspaceId) setSaved(rule);
            void queryClient.invalidateQueries({ queryKey: ['routes'] });
          }}
        />
      ) : null}
      {batchOpen && workspaceId ? (
        <BatchCreate key={scope.key} {...{ inventory }} groups={verifiedGroups} workspaceId={workspaceId} onClose={() => setBatchOpen(false)}
          onDone={() => void queryClient.invalidateQueries({ queryKey: ['routes'] })} />
      ) : null}
    </div>
  );
}
