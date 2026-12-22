import { useEffect } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { usePanelEvents } from '@/app/PanelEvents';
import { isPortalSessionCurrent } from './portalEvents';
import { useTranslation } from 'react-i18next';
import { getRouteStatus, type SyncState } from '../routes/routesApi';

const SYNC_STATES = ['synced', 'bound', 'received', 'pending', 'failed'] as const;

type SyncSnapshot =
  | { kind: 'loading' | 'empty' | 'error' }
  | { kind: 'ready'; counts: Record<SyncState, number>; updatedAt: number };

interface Selection {
  scope: string;
  routeId: string;
  requestId: symbol;
  snapshot: SyncSnapshot;
}

// The existing read endpoint returns the retained node records, not events.
// Let only the aggregate out of this adapter; no raw records or API errors
// enter the portal's state.
async function loadSyncSnapshot(routeId: string): Promise<SyncSnapshot> {
  try {
    const records = await getRouteStatus(routeId);
    if (!Array.isArray(records)) return { kind: 'error' };
    if (records.length === 0) return { kind: 'empty' };

    const counts = { synced: 0, bound: 0, received: 0, pending: 0, failed: 0 };
    let updatedAt = -Infinity;
    for (const record of records) {
      if (record?.route_id !== routeId || !SYNC_STATES.includes(record.state)) {
        return { kind: 'error' };
      }
      const time = typeof record.updated_at === 'string' ? Date.parse(record.updated_at) : NaN;
      if (!Number.isFinite(time)) return { kind: 'error' };
      counts[record.state] += 1;
      updatedAt = Math.max(updatedAt, time);
    }
    return { kind: 'ready', counts, updatedAt };
  } catch {
    return { kind: 'error' };
  }
}

// One controller per mounted portal. No shared query cache or automatic retries.
// Refreshes target the current request of the explicitly opened rule. A closed or replaced request may still
// finish at the transport, but cannot update the current selection.
export function createPortalSyncHistory() {
  let selection: Selection | null = null;
  const listeners = new Set<() => void>();
  const publish = (value: Selection | null) => {
    selection = value;
    listeners.forEach((listener) => listener());
  };

  function read(scope: string, routeId: string) {
    const pending: Selection = { scope, routeId, requestId: Symbol(), snapshot: { kind: 'loading' } };
    publish(pending);
    void loadSyncSnapshot(routeId).then((snapshot) => {
      if (selection === pending) publish({ ...pending, snapshot });
    });
  }

  function close(requestId: symbol) {
    if (selection?.requestId === requestId) publish(null);
  }

  return {
    getSnapshot: () => selection,
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    toggle(scope: string, routeId: string) {
      if (selection?.scope === scope && selection.routeId === routeId) close(selection.requestId);
      else read(scope, routeId);
    },
    refresh(requestId: symbol) {
      if (selection?.requestId === requestId && selection.snapshot.kind !== 'loading') {
        read(selection.scope, selection.routeId);
      }
    },
    close,
  };
}

export function PortalSyncHistory({ id, snapshot, onRefresh }: {
  id: string;
  snapshot: SyncSnapshot;
  onRefresh: () => void;
}) {
  const { t, i18n } = useTranslation('routes');
  const locale = i18n.resolvedLanguage ?? i18n.language;
  const numbers = new Intl.NumberFormat(locale);
  const updatedAt = snapshot.kind === 'ready' ? new Date(snapshot.updatedAt) : null;
  const dateFormat = new Intl.DateTimeFormat(locale, {
    year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit',
    second: '2-digit', timeZoneName: 'short',
  });

  return (
    <section id={id} aria-label={t('portal.syncHistory.title')}
      className="pt-history rv-enter">
      <p className="text-muted-foreground">{t('portal.syncHistory.description')}</p>
      {snapshot.kind === 'loading' ? <p role="status">{t('portal.syncHistory.loading')}</p> : null}
      {snapshot.kind === 'empty' ? <p role="status">{t('portal.syncHistory.empty')}</p> : null}
      {snapshot.kind === 'error' ? <p role="alert" className="text-danger">{t('portal.syncHistory.error')}</p> : null}
      {snapshot.kind === 'ready' && updatedAt ? (
        <>
          <dl className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            {SYNC_STATES.map((state) => (
              <div key={state} data-state={state}>
                <dt className="text-muted-foreground">{t(`syncState.${state}`)}</dt>
                <dd className="font-semibold tabular-nums">{numbers.format(snapshot.counts[state])}</dd>
              </div>
            ))}
          </dl>
          <p className="text-muted-foreground">
            {t('portal.syncHistory.updatedAt')}: <time dateTime={updatedAt.toISOString()}>{dateFormat.format(updatedAt)}</time>
          </p>
        </>
      ) : null}
      <button type="button" onClick={onRefresh} disabled={snapshot.kind === 'loading'}
        className="rv-btn text-xs">
        {snapshot.kind === 'error' ? t('portal.syncHistory.retry') : t('portal.syncHistory.refresh')}
      </button>
    </section>
  );
}

export function useSyncRefresh(syncHistory: ReturnType<typeof createPortalSyncHistory>, openRule: string | undefined,
  historyScope: string | null, userId?: string, workspaceId?: string) {
  const queryClient = useQueryClient();
  const { subscribe } = usePanelEvents();
  useEffect(() => {
    if (!openRule || !historyScope || !workspaceId || !userId) return;
    let timer: number | undefined;
    const stop = subscribe(event => {
      if (event.type !== 'route.status' && event.type !== 'route.stage_changed') return;
      const payload = event.data;
      if (!payload || typeof payload !== 'object' || !('route_id' in payload) || payload.route_id !== openRule
        || ('workspace_id' in payload && payload.workspace_id !== workspaceId)) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        const current = syncHistory.getSnapshot();
        if (current?.scope === historyScope && current.routeId === openRule
          && isPortalSessionCurrent(queryClient, userId, workspaceId)) syncHistory.refresh(current.requestId);
      }, 150);
    });
    return () => { window.clearTimeout(timer); stop(); };
  }, [openRule, historyScope, queryClient, subscribe, syncHistory, userId, workspaceId]);
}
