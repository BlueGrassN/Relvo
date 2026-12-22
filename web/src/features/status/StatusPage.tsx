import { usePanel } from '../../components/shared/Panel';
import { ArrowRight, Megaphone, Pin, Plus, RefreshCw, Search, Server } from 'lucide-react';
import { Link } from 'react-router';
import { AppearanceTools } from '../../components/shared/AppearanceTools';
import { Brand } from '../../components/shared/Brand';
import { StatusCounts } from './StatusCounts';
import './status.css';
import { ShellContext } from '../../app/shellContext';
import { useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { isApiClientError } from '../../api/client';
import { homePath } from '../auth/access';
import { ME_QUERY_KEY, useSession } from '../auth/useSession';
import { localizedError } from '../routes/routeErrors';
import { AnnouncementEditor } from './AnnouncementEditor';
import {
  isStaleStatus,
  STATUS_POLL_INTERVAL_MS,
  type AnnouncementResponse,
} from './statusApi';
import {
  announcementAdminKey, hasNextAnnouncementManagementPage, isAnnouncementAdminCurrent, isAnnouncementManagementCurrent,
  useAnnouncementMutations, useAnnouncements, usePublicStatus, type AnnouncementManagementRead,
} from './useStatus';
/** Show UTC server instants in the viewer's local time with an explicit zone. */
function formatWhen(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  }).format(date);
}

type AdminActor = { key: string };
type ManagementOpening = AnnouncementManagementRead & { actor: AdminActor };
type EditView = { actor: AdminActor; management: ManagementOpening | null };
type EditSelection = { view: EditView; initial: AnnouncementResponse | null };

function announcementInstant(value: unknown): number {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(value)) return NaN;
  const calendarDay = value.slice(0, 10);
  const midnight = new Date(calendarDay + 'T00:00:00Z');
  // Date.parse can silently roll an invalid day into the next month.
  return Number.isFinite(midnight.getTime()) && midnight.toISOString().slice(0, 10) === calendarDay
    ? Date.parse(value) : NaN;
}

export function announcementWindowState(row: Pick<AnnouncementResponse, 'publish_at' | 'expires_at'>, now: number) {
  const start = announcementInstant(row.publish_at);
  const end = row.expires_at == null ? Infinity : announcementInstant(row.expires_at);
  if (!Number.isFinite(start) || Number.isNaN(end) || end <= start) return 'unknown';
  return now < start ? 'scheduled' : now >= end ? 'expired' : 'effective';
}

/**
 * Operations status page: public sanitized aggregates (`GET
 * /status-page`, polled 30s, stale badge from `generated_at`) plus the
 * authenticated announcements viewer (pinned first) with an admin
 * editor. Public variant never redirects to login — a 401 on
 * announcements renders an honest panel instead. Node cards carry
 * only name/status/updated (the DTO structurally excludes ids,
 * addresses, and ports).
 */
export function StatusPage() {
  const { t, i18n } = useTranslation('status');
  const { t: tCommon } = useTranslation('common');
  const { t: tRoutes } = useTranslation('routes');
  const session = useSession();
  const inConsole = Boolean(useContext(ShellContext));
  const Container = inConsole ? 'div' : 'main';
  const queryClient = useQueryClient();
  const candidate = session.status === 'authenticated' && session.error == null ? announcementAdminKey(session.me) : null;
  const actorKey = candidate && isAnnouncementAdminCurrent(queryClient, candidate) ? candidate : null;
  const actor = useMemo(() => actorKey ? { key: actorKey } : null, [actorKey]);
  const mountId = useId();
  const openingSequence = useRef(0);
  const [opening, setOpening] = useState<ManagementOpening | null>(null);
  const management = actor && opening?.actor === actor ? opening : null;
  const locale = i18n.language;
  const statusQuery = usePublicStatus();
  const announcementsQuery = useAnnouncements(management);
  const mutations = useAnnouncementMutations();
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [selection, setSelection] = useState<EditSelection | null>(null);
  const writing = useRef(new WeakSet<EditSelection>());
  const [writeState, setWriteState] = useState<{ editor: EditSelection; message: string | null } | null>(null);

  const managementPage = management && announcementsQuery.isSuccess && !announcementsQuery.isPlaceholderData
    && announcementsQuery.data.managementTicket === management.ticket
    && announcementsQuery.data.page === management.page ? announcementsQuery.data : null;
  const managementReady = managementPage !== null;
  const hasNextManagementPage = management && managementReady && announcementsQuery.fetchStatus === 'idle'
    && hasNextAnnouncementManagementPage(queryClient, management);
  // Re-authorization creates a new view; a hidden draft cannot reappear
  // on re-opening management or on recovery from a failed refresh.
  const editView = useMemo(() => actor && (!management || managementReady)
    ? { actor, management } : null, [actor, management, managementReady]);
  const editing = selection && selection.view === editView ? selection : null;
  const committed = useRef<{ actor: AdminActor | null; management: ManagementOpening | null; editView: EditView | null; editing: EditSelection | null } | null>(null);
  useLayoutEffect(() => {
    committed.current = { actor, management, editView, editing };
    return () => { committed.current = null; };
  }, [actor, management, editView, editing]);
  useLayoutEffect(() => {
    if (!actor) return;
    // Do not miss a revocation and return to the same actor in one render batch.
    return queryClient.getQueryCache().subscribe(({ query }) => {
      const key = query.queryKey;
      if (key.length !== 2 || key[0] !== ME_QUERY_KEY[0] || key[1] !== ME_QUERY_KEY[1]
        || isAnnouncementAdminCurrent(queryClient, actor.key)) return;
      setOpening((current) => current?.actor === actor ? null : current);
      setSelection((current) => current?.view.actor === actor ? null : current);
    });
  }, [actor, queryClient]);

  // Tick so the stale badge ages even while polls pause (hidden tab).
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 15_000);
    return () => window.clearInterval(id);
  }, []);

  const managementNow = management ? Date.now() : nowMs;
  const nextBoundary = Math.min(Infinity, ...(managementPage?.items ?? [])
    .filter((row) => announcementWindowState(row, managementNow) !== 'unknown')
    .flatMap((row) => [announcementInstant(row.publish_at), announcementInstant(row.expires_at)])
    .filter((time) => time > managementNow));
  useEffect(() => {
    if (!Number.isFinite(nextBoundary)) return;
    const delay = Math.max(0, Math.min(nextBoundary - Date.now(), 2_147_483_647));
    const id = window.setTimeout(() => setNowMs(Date.now()), delay);
    return () => window.clearTimeout(id);
  }, [nextBoundary, nowMs]);
  const data = statusQuery.data;
  const [query, setQuery] = useState('');
  const [nonOnline, setNonOnline] = useState(false);
  const nodes = useMemo(() => {
    const match = query.trim().toLowerCase();
    return (data?.nodes ?? []).filter(node => (!nonOnline || node.status !== 'online')
      && node.name.toLowerCase().includes(match));
  }, [data?.nodes, query, nonOnline]);
  const stale = data ? isStaleStatus(data.generated_at, nowMs, STATUS_POLL_INTERVAL_MS) : false;
  const statusErrorCode = isApiClientError(statusQuery.error) ? statusQuery.error.code : undefined;
  const announcementsErrorCode = isApiClientError(announcementsQuery.error)
    ? announcementsQuery.error.code
    : undefined;

  const ownsActor = (owner: AdminActor) => committed.current?.actor === owner
    && isAnnouncementAdminCurrent(queryClient, owner.key);
  const ownsEditView = (view: EditView) => committed.current?.editView === view && ownsActor(view.actor)
    && (!view.management || isAnnouncementManagementCurrent(queryClient, view.management));
  const ownsEditor = (editor: EditSelection) => committed.current?.editing === editor && ownsEditView(editor.view);
  const refresh = () => {
    setNowMs(Date.now());
    void statusQuery.refetch();
    if (!management || (committed.current?.management === management && ownsActor(management.actor))) {
      void announcementsQuery.refetch();
    }
  };

  const chooseManagementPage = (page: number | null) => {
    if (!actor || !ownsActor(actor) || committed.current?.management !== management) return;
    setSelection(null);
    setWriteState(null);
    setOpening(page === null ? null : {
      actor, actorKey: actor.key, page, openingId: mountId + ':' + ++openingSequence.current, ticket: Symbol(),
    });
  };
  const stepManagementPage = (direction: -1 | 1) => {
    if (!management || (direction === -1 ? management.page <= 1
      : !hasNextAnnouncementManagementPage(queryClient, management))) return;
    chooseManagementPage(management.page + direction);
  };
  const openEditor = (initial: AnnouncementResponse | null) => {
    if (!editView || !ownsEditView(editView)) return;
    setWriteState(null);
    setSelection({ view: editView, initial });
  };
  const closeEditor = (editor: EditSelection) => setSelection((current) => current === editor ? null : current);
  const panel = usePanel(() => { if (editing) closeEditor(editing); });
  // A second native submit can arrive before the mutation observer renders
  // the disabled controls. Keep this editor locked through its exit motion.
  const beginWrite = (editor: EditSelection) => {
    if (!ownsEditor(editor) || panel.ref.current?.inert || writing.current.has(editor)) return false;
    writing.current.add(editor);
    setWriteState({ editor, message: null });
    return true;
  };
  const editorCallbacks = (editor: EditSelection) => ({
    onSuccess: () => { if (ownsEditor(editor)) panel.close(); },
    onError: (e: unknown) => {
      writing.current.delete(editor);
      if (ownsEditor(editor)) setWriteState({ editor, message: localizedError(e, (k, o) => tRoutes(k, o)) });
    },
  });
  const saveAnnouncement = (draft: Parameters<typeof mutations.create.mutate>[0]) => {
    if (!editing || !beginWrite(editing)) return;
    if (editing.initial) mutations.update.mutate({ id: editing.initial.id, body: draft }, editorCallbacks(editing));
    else mutations.create.mutate(draft, editorCallbacks(editing));
  };

  const announcements = (management ? managementPage : announcementsQuery.data)?.items ?? [];
  const announcementsPending = announcementsQuery.isPending || Boolean(management && !managementPage && !announcementsQuery.isError);
  const formatAnnouncementTime = (value: string) => management && !Number.isFinite(announcementInstant(value))
    ? t('announcementManagement.unknownTime') : formatWhen(value, locale);

  return (
    <Container className="rv-page status-public">
      {!inConsole && <div className="status-bar">
        <Brand />
        <div className="status-bar-actions">
          <AppearanceTools />
          <Link to={session.status === 'authenticated' ? homePath(session.me) : '/login'} className="rv-btn">
            <span>{t(session.status === 'authenticated' ? 'dashboard' : 'login')}</span><ArrowRight aria-hidden />
          </Link>
        </div>
      </div>}
      <header className="rv-page-head">
        <div>
          <h1 className="rv-title">{inConsole ? tCommon('nav.status') : t('title')}</h1>
          <p className="rv-subtitle">{t('pollHint')}</p>
        </div>
        <button type="button" className="rv-btn" onClick={refresh} disabled={statusQuery.isFetching}>
          <RefreshCw className={statusQuery.isFetching ? 'motion-safe:animate-spin' : ''} aria-hidden />
          {tCommon('actions.refresh')}
        </button>
      </header>

      {data && (
        <p className="status-stamp" role="status">
          {t('summary.lastUpdated', { when: formatWhen(data.generated_at, locale) })}{' '}
          <span className={stale ? 'rv-badge bg-warning/10 text-warning' : 'rv-badge bg-accent/10 text-accent'}>
            <span className="status-dot" aria-hidden />{stale ? t('summary.stale') : t('summary.fresh')}
          </span>
        </p>
      )}

      {statusQuery.isPending ? (
        <p className="rv-card rv-empty" role="status">{tCommon('table.loading')}</p>
      ) : statusQuery.isError ? (
        <p role="alert" className="rounded-xl border border-danger/30 bg-danger/5 p-4 text-danger">
          {statusErrorCode === 'RATE_LIMITED' ? t('errors.rateLimited') : t('errors.generic')}
        </p>
      ) : data ? (
        <>
          <StatusCounts data={data} />
          <section className="rv-card" aria-label={t('nodeHealth')}>
            <header className="rv-card-head">
              <h2 className="flex items-center gap-2"><Server size={18} aria-hidden />{t('nodeHealth')}</h2>
              {(data.nodes.length > 0 || query || nonOnline) && (
                <div className="status-filter">
                  {(data.nodes.length > 5 || query) && (
                    <label className="rv-input-icon">
                      <Search aria-hidden />
                      <input type="search" className="rv-field" value={query}
                        placeholder={t('nodesPanel.search')} aria-label={t('nodesPanel.search')}
                        onChange={(e) => setQuery(e.target.value)} />
                    </label>
                  )}
                  {(nonOnline || data.nodes.some(node => node.status !== 'online')) && (
                    <button type="button" className="rv-btn" aria-pressed={nonOnline}
                      onClick={() => setNonOnline(!nonOnline)}>{t('nodesPanel.nonOnline')}</button>
                  )}
                </div>
              )}
            </header>
            {data.nodes.length === 0 ? (
              <p className="status-note">{t('nodesPanel.empty')}</p>
            ) : nodes.length === 0 ? (
              <div className="status-note flex flex-wrap items-center gap-3" role="status">
                {t('nodesPanel.noMatch')}
                <button type="button" className="rv-btn" onClick={() => { setQuery(''); setNonOnline(false); }}>
                  {t('nodesPanel.showAll')}
                </button>
              </div>
            ) : (
              <ul className="status-node-list">
                {nodes.map((node, index) => (
                  <li key={`${node.name}-${index}`}>
                    <span className="wrap-anywhere text-sm font-medium">{node.name}</span>
                    <span className="rv-badge">
                      <span className="status-dot" data-state={node.status} aria-hidden />
                      {t(`nodeStatus.${node.status}`, { defaultValue: t('nodeStatus.unknown') })}
                    </span>
                    <p className="text-xs text-muted-foreground">
                      {node.updated_at
                        ? t('nodesPanel.updatedAt', { when: formatWhen(node.updated_at, locale) })
                        : t('nodesPanel.neverSynced')}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      ) : null}

      <section className="rv-card" aria-label={t('announcements')}>
        <div className="rv-card-head">
          <h2 className="flex items-center gap-2"><Megaphone size={18} aria-hidden />{t('announcements')}</h2>
          {actor ? (
            <div className="flex flex-wrap gap-2">
              <button type="button" className="rv-btn" aria-pressed={management !== null} onClick={() => chooseManagementPage(management ? null : 1)}>
                {t(management ? 'announcementManagement.close' : 'announcementManagement.open')}
              </button>
              {editView ? (
                <button type="button" className="rv-btn rv-primary" onClick={() => openEditor(null)}><Plus aria-hidden />{t('announcementForm.new')}</button>
              ) : null}
            </div>
          ) : null}
        </div>
        {management ? (
          <div className="space-y-3 border-b border-border bg-background/60 p-5">
            <p className="text-xs text-muted-foreground">{t('announcementManagement.pageHint')}</p>
            <nav aria-label={t('announcementManagement.pagination')} className="flex flex-wrap items-center gap-2">
              <button type="button" className="rv-btn" disabled={management.page <= 1} onClick={() => stepManagementPage(-1)}>
                {t('announcementManagement.previous')}
              </button>
              <span role="status" className="text-xs text-muted-foreground">
                {t('announcementManagement.currentPage', { page: new Intl.NumberFormat(locale).format(management.page) })}
              </span>
              <button type="button" className="rv-btn" disabled={!hasNextManagementPage} onClick={() => stepManagementPage(1)}>
                {t('announcementManagement.next')}
              </button>
            </nav>
          </div>
        ) : null}
        {announcementsPending ? (
          <p className="status-note">{tCommon('table.loading')}</p>
        ) : announcementsQuery.isError ? (
          !management && announcementsErrorCode === 'UNAUTHORIZED' ? (
            <p className="status-note"><Link to="/login" className="text-primary">{t('errors.unauthorized')}</Link></p>
          ) : (
            <p role="alert" className="p-5 text-sm text-danger">
              {t(management ? 'announcementManagement.loadError' : 'announcementsPanel.loadError')}
            </p>
          )
        ) : announcements.length === 0 ? (
          <p className="status-note">{t(management ? 'announcementManagement.empty' : 'announcementsPanel.empty')}</p>
        ) : (
          <ul className="status-notices">
            {announcements.map((ann) => (
              <li key={ann.id}>
                <div className="flex flex-wrap items-center gap-2">
                  {ann.pinned ? (
                    <span className="rv-badge"><Pin size={12} aria-hidden />
                      {t('announcementsPanel.pinned')}
                    </span>
                  ) : null}
                  <span className="rv-badge" data-severity={ann.severity}>{t(`severity.${ann.severity}`)}</span>
                  <span className="text-base font-semibold">{ann.title}</span>
                  {management ? (
                    <>
                      <span className="text-xs text-muted-foreground">{t('announcementManagement.' + announcementWindowState(ann, managementNow))}</span>
                      <span className="text-xs text-muted-foreground">{t(ann.workspace_id == null ? 'announcementManagement.globalScope' : 'announcementManagement.workspaceScope')}</span>
                    </>
                  ) : null}
                  {editView ? (
                    <button type="button" className="rv-btn ml-auto" onClick={() => openEditor(ann)}>
                      {t('announcementForm.edit')}
                    </button>
                  ) : null}
                </div>
                <p className="my-3 whitespace-pre-wrap text-sm leading-relaxed">{ann.body}</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  {t(management ? 'announcementManagement.publishAt' : 'announcementsPanel.publishAt')} {formatAnnouncementTime(ann.publish_at)}
                  {(management ? ann.expires_at != null : !!ann.expires_at) && ann.expires_at != null
                    ? ` · ${t('announcementsPanel.expiresAt')} ${formatAnnouncementTime(ann.expires_at)}` : ''}
                </p>
              </li>
            ))}
          </ul>
        )}
      </section>

      {editing ? (
        <AnnouncementEditor
          key={editing.initial?.id ?? 'new'}
          initial={editing.initial}
          busy={writeState?.editor === editing && writeState.message === null}
          error={writeState?.editor === editing ? writeState.message : null}
          panel={panel}
          onSave={saveAnnouncement}
          onDelete={editing.initial ? (id) => {
            if (id === editing.initial?.id && beginWrite(editing)) mutations.remove.mutate(id, editorCallbacks(editing));
          } : undefined}
        />
      ) : null}
    </Container>
  );
}
