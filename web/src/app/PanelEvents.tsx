import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { connectPanelEvents, type PanelStreamEvent, type PanelStreamHandle } from '@/api/client';
import type { MeResponse } from '@/features/auth/authApi';
import { ME_QUERY_KEY, useSession, type SessionStatus } from '@/features/auth/useSession';

export type PanelEventListener = (event: PanelStreamEvent) => void;

export interface PanelEventsContextValue {
  /** Most recent event other than high-frequency rule rate samples, for simple consumers/debugging. */
  lastEvent: PanelStreamEvent | null;
  /**
   * Subscribe to subsequent stream events and return an unsubscribe
   * function. Features handle their own cache invalidation here.
   * The provider handles `resync.required`.
   */
  subscribe: (listener: PanelEventListener) => () => void;
  /** True while the authenticated stream is connecting/connected. */
  connected: boolean;
}

const PanelEventsContext = createContext<PanelEventsContextValue | null>(null);

function sessionScope(client: QueryClient) {
  const me = client.getQueryData<MeResponse>(ME_QUERY_KEY);
  if (!me?.user_id || !Array.isArray(me.scopes)) return;
  return JSON.stringify([me.user_id, me.tenant_id, me.role, me.auth_method, [...me.scopes].sort()]);
}

/** A back/forward cache entry is frozen without unmounting React. Release
 * its HTTP connection on pagehide, but keep ordinary background tabs live. */
export function bindPanelEvents(
  status: SessionStatus, client: QueryClient, publish: PanelEventListener, setConnected: (value: boolean) => void,
) {
  if (status !== 'authenticated' || typeof EventSource === 'undefined') return;
  let handle: PanelStreamHandle | undefined;
  let stopWaiting: (() => void) | undefined;
  let scope: string | undefined;

  function connect(checkedSessionHash?: string) {
    let needsSync = checkedSessionHash !== undefined;
    handle = connectPanelEvents({
      onEvent: event => {
        if (event.type === 'resync.required') void client.invalidateQueries();
        publish(event);
      },
      onOpen: () => {
        setConnected(true);
        if (!needsSync) return;
        // Subscribe before refetching so changes during restoration are covered.
        needsSync = false;
        void client.invalidateQueries({ predicate: query => query.queryHash !== checkedSessionHash });
        publish({ type: 'resync.required', data: null, lastEventId: '' });
      },
      onError: () => setConnected(false),
    });
  }

  function close() {
    scope = sessionScope(client);
    stopWaiting?.();
    stopWaiting = undefined;
    handle?.close();
    handle = undefined;
    setConnected(false);
  }

  function restore(event: PageTransitionEvent) {
    if (!event.persisted || handle || stopWaiting) return;
    const cache = client.getQueryCache();
    const session = cache.find({ queryKey: ME_QUERY_KEY });
    if (!session) return;
    // The cookie may have changed while frozen. Wait for a fresh response,
    // even if the browser is offline. A failed refetch can retain cached data.
    stopWaiting = cache.subscribe(change => {
      if (change.type !== 'updated' || change.query !== session
        || change.action.type !== 'success' || change.action.manual) return;
      stopWaiting?.();
      stopWaiting = undefined;
      if (!scope || sessionScope(client) !== scope) return window.location.reload();
      connect(session.queryHash);
    });
    void client.invalidateQueries({ queryKey: ME_QUERY_KEY, exact: true });
  }

  connect();
  window.addEventListener('pagehide', close);
  window.addEventListener('pageshow', restore);
  return () => {
    window.removeEventListener('pagehide', close);
    window.removeEventListener('pageshow', restore);
    close();
  };
}

/**
 * Shell-level SSE wiring: opens `connectPanelEvents` only after
 * `GET /auth/me` succeeds, closes it on logout/unmount, invalidates
 * all queries on `resync.required` (server-signalled lag), and fans
 * every other event out to subscribers via context. No feature logic
 * lives here.
 */
export function PanelEventsProvider({ children }: { children: ReactNode }) {
  const { status } = useSession();
  const queryClient = useQueryClient();
  const listenersRef = useRef<Set<PanelEventListener>>(new Set());
  const [lastEvent, setLastEvent] = useState<PanelStreamEvent | null>(null);
  const [connected, setConnected] = useState(false);

  const subscribe = useCallback((listener: PanelEventListener) => {
    listenersRef.current.add(listener);
    return () => {
      listenersRef.current.delete(listener);
    };
  }, []);

  useEffect(() => bindPanelEvents(status, queryClient, event => {
    // Avoid re-rendering every dashboard, menu and editor for each rate
    // sample. Only mounted rate subscribers need those measurements.
    if (event.type !== 'route.rate') setLastEvent(event);
    listenersRef.current.forEach((listener) => listener(event));
  }, setConnected), [status, queryClient]);

  const value = useMemo<PanelEventsContextValue>(
    () => ({ lastEvent, subscribe, connected }),
    [lastEvent, subscribe, connected],
  );

  return <PanelEventsContext.Provider value={value}>{children}</PanelEventsContext.Provider>;
}

export function usePanelEvents(): PanelEventsContextValue {
  const ctx = useContext(PanelEventsContext);
  if (!ctx) throw new Error('usePanelEvents must be used inside <PanelEventsProvider>');
  return ctx;
}
