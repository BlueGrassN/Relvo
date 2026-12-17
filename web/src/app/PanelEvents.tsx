import { useQueryClient } from '@tanstack/react-query';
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
import { connectPanelEvents, type PanelStreamEvent } from '@/api/client';
import { useSession } from '@/features/auth/useSession';

export type PanelEventListener = (event: PanelStreamEvent) => void;

export interface PanelEventsContextValue {
  /** Most recent stream event (any type), for simple consumers/debugging. */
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

  useEffect(() => {
    if (status !== 'authenticated' || typeof EventSource === 'undefined') return;

    const handle = connectPanelEvents({
      onEvent: (event) => {
        if (event.type === 'resync.required') {
          void queryClient.invalidateQueries();
        }
        setLastEvent(event);
        listenersRef.current.forEach((listener) => listener(event));
      },
      onOpen: () => setConnected(true),
      onError: () => setConnected(false),
    });

    return () => {
      handle.close();
      setConnected(false);
    };
  }, [status, queryClient]);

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
