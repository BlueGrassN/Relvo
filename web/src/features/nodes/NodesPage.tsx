import { PageActions } from '../../app/PageActions';
import { Activity, Gauge, Route, RefreshCw, BookOpenText, FolderTree, KeyRound, Pause, Pencil, Play, Server, Trash2 } from 'lucide-react';
import { NetworkActions, NetworkEmpty, NetworkSwitch, NetworkTools, NodeTool } from './NetworkTools';
import './network.css';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useLayoutEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { useShellContext } from '../../app/shellContext';
import { DataTable, type DataTableColumn } from '../../components/shared/DataTable';
import {
  deleteNode,
  drainNode,
  listNodes,
  nodeErrorKey,
  resumeNode,
  summarizeTunnelEndpoint,
  type NodeResponse,
} from './api';
import { useSession } from '../auth/useSession';
import { RingLogDialog } from './diag/RingLogDialog';
import { createRingLogViewer, ringLogActor } from './diag/ringLog';
import { ConfirmDialog } from './ConfirmDialog';
import { AgentSetupGate } from './AgentSetupGate';
import { EnrollTokenDialog } from './EnrollTokenDialog';
import { NodeEditorDrawer } from './NodeEditorDrawer';
import { LinkedNodeEditor } from './LinkedNodeEditor';
import { NodeGroupsPanel } from './NodeGroupsPanel';
import { NodeUsageCell } from './NodeUsageCell';
import { UserRateDialog } from './UserRateDialog';

type StatusFilter = NodeResponse['status'] | 'pending' | '';

function displayStatus(node: NodeResponse) {
  return node.status === 'offline' && !node.ed25519_pubkey && node.origin === 'local' ? 'pending' : node.status;
}

const STATUS_VALUES: readonly Exclude<StatusFilter, ''>[] = [
  'online',
  'offline',
  'pending',
  'drain',
  'paused_quota',
];
/**
 * Nodes & groups page (`/nodes`). Server-paginated via the landed
 * `PageQuery` conventions (`page/per_page/q/sort`); node sorts are
 * the backend-supported `name|status|config_version` (±`-` desc).
 * Status actions use only landed routes: Drain (`POST …/drain`),
 * Resume (`POST …/resume` → offline). There is no manual pause
 * route — `paused_quota` is billing-owned (backend rejects admin
 * transitions to it), so it renders as a badge + hint, never a lock.
 * Status filtering is client-side over the loaded page because the
 * landed `PageQuery` has no status parameter (search `q` is the
 * server filter); totals/pagination always reflect the server.
 */
export function NodesPage() {
  const { t, i18n } = useTranslation('nodes');
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = searchParams.get('tab') === 'groups' ? 'groups' : 'nodes';
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);
  const [sort, setSort] = useState('name');
  const [searchInput, setSearchInput] = useState('');
  const [queryText, setQueryText] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('');
  const [editorNode, setEditorNode] = useState<NodeResponse | null | 'create'>(null);
  const [install, setInstall] = useState<{ node: NodeResponse; created?: boolean } | null>(null);
  const setEnrollNode = (node: NodeResponse | null) => setInstall(node ? { node } : null);
  const editId = searchParams.get('edit');
  const dismissSetup = () => {
    const next = new URLSearchParams(searchParams);
    next.delete('edit');
    next.delete('create');
    setSearchParams(next, { replace: true });
  };
  const [joining, setJoining] = useState<NodeResponse | null>(null);
  const [rateNode, setRateNode] = useState<NodeResponse | null>(null);
  const [drainTarget, setDrainTarget] = useState<NodeResponse | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<NodeResponse | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const queryClient = useQueryClient();
  const { registerPaletteCommand } = useShellContext();
  const session = useSession();
  const canCreate = session.status === 'authenticated' && !session.error && session.me?.role === 'super_admin';
  const fromHome = tab === 'nodes' && editId === null && searchParams.get('create') === '1' && canCreate;
  const logActor = session.status === 'authenticated' && session.error == null ? ringLogActor(session.me) : null;
  const logViewer = useMemo(() => createRingLogViewer(queryClient), [queryClient]);
  const log = useSyncExternalStore(logViewer.subscribe, logViewer.getSnapshot, logViewer.getSnapshot);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQueryText(searchInput.trim());
      setPage(1);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const nodesQuery = useQuery({
    queryKey: ['nodes', page, perPage, queryText, sort],
    queryFn: () =>
      listNodes({ page, per_page: perPage, q: queryText === '' ? undefined : queryText, sort }),
    enabled: tab === 'nodes',
    retry: false,
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['nodes'] });
    void queryClient.invalidateQueries({ queryKey: ['node-groups'] });
  };

  const closeEditor = () => { setEditorNode(null); if (fromHome) dismissSetup(); };
  const closeInstall = () => { setEnrollNode(null); invalidate(); };

  const drainMutation = useMutation({
    mutationFn: (node: NodeResponse) => drainNode(node.id),
    onSuccess: () => { setActionError(null); setDrainTarget(null); invalidate(); },
    onError: (error) => setActionError(t(nodeErrorKey(error))),
  });
  const resumeMutation = useMutation({
    mutationFn: (node: NodeResponse) => resumeNode(node.id),
    onSuccess: () => { setActionError(null); invalidate(); },
    onError: (error) => setActionError(t(nodeErrorKey(error))),
  });
  const deleteMutation = useMutation({
    mutationFn: (node: NodeResponse) => deleteNode(node.id),
    onSuccess: () => { setActionError(null); setDeleteTarget(null); invalidate(); },
    onError: (error) => setActionError(t(nodeErrorKey(error))),
  });

  const rows = useMemo(() => {
    const items = nodesQuery.data?.items ?? [];
    return statusFilter === '' ? items : items.filter((n) => displayStatus(n) === statusFilter);
  }, [nodesQuery.data, statusFilter]);

  const showLog = log && log.actor === logActor && tab === 'nodes' && nodesQuery.isSuccess
    && !nodesQuery.isPlaceholderData && rows.some((row) => row.id === log.node.id);
  useLayoutEffect(() => {
    if (log && !showLog) logViewer.close();
  }, [log, logViewer, showLog]);

  // Palette: create/edit shortcuts; loaded node names ride as keywords.
  useEffect(() => {
    const unregisterCreate = registerPaletteCommand({
      id: 'nodes.create',
      labelKey: 'actions.create',
      labelNs: 'nodes',
      run: () => setEditorNode('create'),
    });
    const unregisterNodeCommands = (nodesQuery.data?.items ?? []).map((node) =>
      registerPaletteCommand({
        id: `nodes.edit.${node.id}`,
        labelKey: 'actions.edit',
        labelNs: 'nodes',
        keywords: [node.name, node.id],
        run: () => setEditorNode(node),
      }),
    );
    return () => {
      unregisterCreate();
      unregisterNodeCommands.forEach((unregister) => unregister());
    };
  }, [registerPaletteCommand, nodesQuery.data]);

  const setTab = (next: 'nodes' | 'groups') => {
    if (next === 'nodes') setJoining(null);
    const nextParams = new URLSearchParams(searchParams);
    nextParams.delete('edit');
    nextParams.delete('create');
    if (next === 'groups') nextParams.set('tab', 'groups');
    else nextParams.delete('tab');
    setSearchParams(nextParams, { replace: true });
  };

  const join = (node: NodeResponse) => {
    setEnrollNode(null);
    setJoining(node);
    setTab('groups');
  };

  const initialList = page === 1 && !searchInput && !queryText && !statusFilter;
  const firstRun = initialList && nodesQuery.isSuccess && nodesQuery.data.total === 0;
  const columns: DataTableColumn<NodeResponse>[] = [
    {
      key: 'name',
      header: t('columns.name'),
      sortKey: 'name',
      render: (node) => (
        <div className="flex items-center gap-3">
          <span className="net-symbol"><Server size={18} aria-hidden /></span>
          <div>
            <button type="button" className="block text-left font-semibold hover:text-primary" onClick={() => setEditorNode(node)}>
              <bdi>{node.name}</bdi>
            </button>
            <p className="text-xs text-muted-foreground">{t(`origin.${node.origin}`)}{node.provider && <> · <bdi>{node.provider}</bdi></>}</p>
          </div>
        </div>
      ),
    },
    {
      key: 'status',
      header: t('columns.status'),
      sortKey: 'status',
      render: (node) => <span className="rv-badge net-status" data-status={node.status}>
        {t(`status.${displayStatus(node)}`)}
      </span>,
    },
    {
      key: 'endpoints',
      header: t('columns.endpoints'),
      render: (node) => (
        <>
          <span className="net-cell-label">{t('columns.endpoints')}</span>
          <bdi className="font-mono text-xs">{node.tunnel_endpoint == null
            ? t('setup.direct') : summarizeTunnelEndpoint(node.tunnel_endpoint)}</bdi>
          {node.expires_at && <p className="text-xs text-muted-foreground">
            {t('columns.expires')} · {new Date(node.expires_at).toLocaleDateString(i18n.language)}
          </p>}
        </>
      ),
    },
    {
      key: 'usage',
      header: t('columns.usage'),
      render: (node) => <><span className="net-cell-label">{t('columns.usage')}</span><NodeUsageCell node={node} /></>,
    },
    {
      key: 'version',
      header: t('columns.configVersion'),
      sortKey: 'config_version',
      render: (node) => <><span className="net-cell-label">{t('columns.configVersion')}</span><span className="rv-badge">#{node.config_version}</span></>,
    },
    {
      key: 'actions',
      header: t('columns.actions'),
      render: (node) => (
        <div className="net-actions" role="group" aria-label={node.name}>
          <button type="button" className="net-edit" onClick={() => setEditorNode(node)}>
            <Pencil size={15} aria-hidden />{t('actions.editShort')}
          </button>
          {displayStatus(node) === 'pending' && <button className="rv-btn net-action-text" type="button" onClick={() => setEnrollNode(node)}>
            <KeyRound aria-hidden />{t('actions.install')}
          </button>}
          <NetworkActions name={node.name}>
            {node.status === 'online' && canCreate && <Link to="/routes?create=1" state={{ ingressNodeId: node.id }}>
              <Route aria-hidden />{t('actions.forward')}
            </Link>}
            {displayStatus(node) !== 'pending' && <NodeTool icon={KeyRound} label={t('actions.enroll')} action={() => setEnrollNode(node)} />}
            {node.status === 'online' && (
              <NodeTool icon={FolderTree} label={t('actions.join')} action={() => join(node)} />
            )}
            {logActor && node.status === 'online' && <Link to="/diag" state={{ probingNodeId: node.id }}>
              <Activity aria-hidden />{t('actions.diagnose')}
            </Link>}
            {logActor && nodesQuery.isSuccess && !nodesQuery.isPlaceholderData && (
              <NodeTool icon={BookOpenText} label={t('log.title')} action={() => logViewer.open(node, logActor)} />
            )}
            {canCreate && node.origin === 'local' && (
              <NodeTool icon={Gauge} label={t('userRate.title')} action={() => setRateNode(node)} />
            )}
            {(node.status === 'drain' || node.status === 'paused_quota') && (
              <NodeTool icon={Play} label={t('actions.resume')} disabled={resumeMutation.isPending}
                action={() => { setActionError(null); resumeMutation.mutate(node); }} />
            )}
            {node.status !== 'drain' && (
              <NodeTool icon={Pause} label={t('actions.drain')} disabled={drainMutation.isPending}
                action={() => { setActionError(null); setDrainTarget(node); }} />
            )}
            <NodeTool danger icon={Trash2} label={t('actions.delete')} disabled={deleteMutation.isPending}
              action={() => { setActionError(null); setDeleteTarget(node); }} />
          </NetworkActions>
        </div>
      ),
    },
  ];

  return (
    <div className="rv-page">
      <header className="rv-page-head">
        <div>
          <h1 className="rv-title">{t('title')}</h1>
          {tab === 'groups' && <p className="rv-subtitle">{t('groups.subtitle')}</p>}
        </div>
        <PageActions parent="nodes">
          <NetworkSwitch label={t('title')} current={tab} onChange={setTab} options={[
            { value: 'nodes', label: t('tabs.nodes'), icon: Server },
            { value: 'groups', label: t('tabs.groups'), icon: FolderTree },
          ]} />
        </PageActions>
      </header>
      {tab === 'nodes' && editId !== null && !editorNode && !install && session.status === 'authenticated'
        && !session.error && session.me?.role === 'super_admin' && <LinkedNodeEditor
          id={editId} key={editId + session.me.user_id} actor={session.me.user_id}
          close={dismissSetup} configured={setEnrollNode} />}
      {tab === 'groups' ? (
        <NodeGroupsPanel start={searchParams.get('create') === '1' && canCreate} dismissStart={dismissSetup}
          joining={joining} clearJoining={() => setJoining(null)} />
      ) : initialList && nodesQuery.isPending ? (
        <div className="rv-card rv-empty" role="status">{t('common:table.loading')}</div>
      ) : firstRun ? (
        <section className="rv-card rv-empty net-tools net-first">
          <NetworkEmpty filtered={false} reset={() => setPage(1)} create={() => setEditorNode('create')} />
        </section>
      ) : (
        <section className="rv-card net-directory rv-enter">
          <NetworkTools value={searchInput} onChange={setSearchInput} onCreate={() => setEditorNode('create')}>
            <NodeTool icon={RefreshCw} label={t('actions.refresh')} action={() => void nodesQuery.refetch()}
              disabled={nodesQuery.isFetching} />
            <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as StatusFilter)}
              className="rv-field" aria-label={t('columns.status')} aria-describedby={statusFilter ? 'node-filter-hint' : undefined}>
              <option value="">{t('filters.statusAll')}</option>
              {STATUS_VALUES.map((value) => (
                <option key={value} value={value}>{t(`status.${value}`)}</option>
              ))}
            </select>
          </NetworkTools>
          {actionError && !deleteTarget && !drainTarget && <p role="alert" className="p-4 text-danger">{actionError}</p>}
          <DataTable
            empty={<NetworkEmpty filtered={Boolean(queryText || statusFilter || page > 1)}
              reset={() => { setPage(1); setStatusFilter(''); setSearchInput(''); }}
              create={() => setEditorNode('create')} />}
            selectable={false}
            columns={columns}
            data={rows}
            rowKey={(node) => node.id}
            page={page}
            perPage={perPage}
            total={nodesQuery.data?.total ?? 0}
            onPageChange={setPage}
            onPerPageChange={(value) => { setPerPage(value); setPage(1); }}
            loading={nodesQuery.isPending}
            error={nodesQuery.isError ? t(nodeErrorKey(nodesQuery.error)) : undefined}
            sort={sort}
            onSortChange={(value) => { setSort(value); setPage(1); }}
          />
          {(statusFilter || rows.some(node => node.status === 'paused_quota')) && <footer className="border-t border-border px-5 py-3 text-xs text-muted-foreground">
            {statusFilter && <p id="node-filter-hint">{t('filters.pageOnlyHint')}</p>}
            {rows.some((item) => item.status === 'paused_quota') && <p>{t('statusPauseHint')}</p>}
          </footer>}
        </section>
      )}

      {log && showLog ? <RingLogDialog viewer={logViewer} view={log} /> : null}

      {editorNode && editorNode !== 'create' ? (
        <NodeEditorDrawer node={editorNode} onClose={() => setEditorNode(null)}
          onCreated={setEnrollNode} onConfigured={setEnrollNode} />
      ) : editorNode === 'create' || fromHome ? (
        <AgentSetupGate onClose={closeEditor} creating>
          {() => <NodeEditorDrawer node={null} onClose={closeEditor}
            onCreated={node => setInstall({ node, created: true })} onConfigured={setEnrollNode} />}
        </AgentSetupGate>
      ) : null}

      {install && (
        <AgentSetupGate onClose={closeInstall}>
          {address => <EnrollTokenDialog node={install.node} created={install.created} onJoin={join}
            address={address} onClose={closeInstall} />}
        </AgentSetupGate>
      )}

      {rateNode && <UserRateDialog node={rateNode} onClose={() => setRateNode(null)} onSaved={invalidate} />}
      {drainTarget ? (
        <ConfirmDialog
          title={t('confirm.drainTitle')}
          body={t('confirm.drainBody', { name: drainTarget.name })}
          confirmLabel={t('actions.drain')}
          pending={drainMutation.isPending}
          onConfirm={() => drainMutation.mutate(drainTarget)}
          error={actionError}
          onCancel={() => { setActionError(null); setDrainTarget(null); }}
        />
      ) : null}

      {deleteTarget ? (
        <ConfirmDialog
          title={t('confirm.deleteNodeTitle')}
          body={t('confirm.deleteNodeBody', { name: deleteTarget.name })}
          pending={deleteMutation.isPending}
          onConfirm={() => deleteMutation.mutate(deleteTarget)}
          error={actionError}
          onCancel={() => { setActionError(null); setDeleteTarget(null); }}
        />
      ) : null}
    </div>
  );
}
