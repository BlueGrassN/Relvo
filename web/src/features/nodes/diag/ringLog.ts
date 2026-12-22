import type { QueryClient } from '@tanstack/react-query';
import { z } from 'zod';
import { apiClient, isApiClientError, unwrapApiData } from '../../../api/client';
import { ADMIN_ROLES, type MeResponse } from '../../auth/authApi';
import { ME_QUERY_KEY } from '../../auth/useSession';
import { nodeErrorKey, type NodeResponse } from '../api';

export const LOG_LEVELS = ['trace', 'debug', 'info', 'warn', 'error'] as const;
export const LOG_LIMITS = [20, 50, 100, 250, 512] as const;
export const LOG_WINDOWS = [0, 5, 30, 60, 1440] as const;

export interface RingLogFilters {
  limit: number;
  level: string;
  minutes: number;
  routeId?: string;
}

const entry = z.object({
  route_id: z.uuid().optional(),
  timestamp: z.iso.datetime({ offset: true }),
  level: z.enum(LOG_LEVELS),
  target: z.string().max(2048),
  // The agent caps messages at 512 Unicode characters. A character
  // can take two UTF-16 code units in JavaScript.
  message: z.string().max(1024),
});
type Entry = z.infer<typeof entry>;

type Node = Pick<NodeResponse, 'id' | 'name'>;
type Result = { status: 'idle' | 'loading' }
  | { status: 'ready'; entries: Entry[] }
  | { status: 'failed'; errorKey: string };
export type RingLogView = { node: Node; filters: RingLogFilters; actor: string; result: Result };

export function ringLogActor(me?: MeResponse | null): string | null {
  if (!me?.user_id || !me.auth_method || !ADMIN_ROLES.has(me.role)
    || !Array.isArray(me.scopes) || !me.scopes.includes('diag:run')) return null;
  return JSON.stringify([me.user_id, me.role, me.tenant_id ?? null, me.auth_method, [...new Set(me.scopes)].sort()]);
}

// Keep runtime checks on the response even with the generated DTO.
type RingLogGet = (path: string, init: {
  cache: 'no-store'; signal: AbortSignal; params: { query: Record<string, string | number> };
}) => Parameters<typeof unwrapApiData>[0];

class InvalidLog extends Error {}

async function fetchLog(nodeId: string, filters: RingLogFilters, signal: AbortSignal) {
  const { limit, level, minutes } = filters;
  if (!LOG_LIMITS.some((n) => n === limit) || !LOG_WINDOWS.some((n) => n === minutes)
    || (level !== '' && !LOG_LEVELS.some((v) => v === level))) throw new InvalidLog();
  const query: Record<string, string | number> = { max_entries: limit };
  if (filters.routeId !== undefined) {
    if (!z.uuid().safeParse(filters.routeId).success) throw new InvalidLog();
    query.route_id = filters.routeId;
  }
  if (level) query.min_level = level;
  if (minutes) query.since_unix = Math.max(0, Math.floor(Date.now() / 1000) - minutes * 60);
  const get = apiClient.GET as unknown as RingLogGet;
  const data = await unwrapApiData(get(`/api/v1/nodes/${encodeURIComponent(nodeId)}/ring-log`, {
    cache: 'no-store', signal, params: { query },
  }));
  const parsed = z.object({ node_id: z.literal(nodeId), entries: z.array(entry).max(limit) }).safeParse(data);
  if (!parsed.success || (filters.routeId && parsed.data.entries.some(row => row.route_id !== filters.routeId))) {
    throw new InvalidLog();
  }
  // The agent returns the latest matching records in chronological order.
  return parsed.data.entries.reverse();
}

/** One transient viewer per Nodes page. React Query contains the current
 * identity but never sees a log entry or a request for a log. */
export function createRingLogViewer(client: QueryClient) {
  const cache = client.getQueryCache();
  const auth = () => cache.find<MeResponse>({ queryKey: ME_QUERY_KEY, exact: true });
  const listeners = new Set<() => void>();
  let view: RingLogView | null = null;
  let owner: ReturnType<typeof auth>;
  let pending: AbortController | undefined;

  function publish(next: RingLogView | null) {
    view = next;
    for (const notify of listeners) notify();
  }

  function close() {
    pending?.abort();
    pending = undefined;
    owner = undefined;
    if (view) publish(null);
  }

  function authorized(actor: string) {
    const query = auth();
    return query && query === owner && query.state.status === 'success'
      && query.state.error == null && ringLogActor(query.state.data) === actor;
  }

  return {
    getSnapshot: () => view,
    subscribe(notify: () => void) {
      listeners.add(notify);
      // Observe every transition synchronously, including an account change
      // and immediate return before React renders again.
      const stop = cache.subscribe(({ type }) => {
        if (view && (type === 'updated' || type === 'removed' || type === 'added') && !authorized(view.actor)) close();
      });
      return () => {
        stop();
        listeners.delete(notify);
        if (!listeners.size) close();
      };
    },
    open(node: Node, actor: string, routeId?: string) {
      close();
      owner = auth();
      if (!listeners.size || !authorized(actor) || !node.id) return;
      publish({
        node: { id: node.id, name: node.name }, actor,
        filters: routeId
          ? { limit: 20, level: 'error', minutes: 0, routeId }
          : { limit: 100, level: '', minutes: 0 },
        result: { status: 'idle' },
      });
    },
    close,
    filter(current: RingLogView, patch: Partial<Omit<RingLogFilters, 'routeId'>>) {
      if (view !== current) return;
      pending?.abort();
      pending = undefined;
      publish({ ...current, filters: { ...current.filters, ...patch }, result: { status: 'idle' } });
    },
    async load(current: RingLogView) {
      if (view !== current || pending) return;
      if (!authorized(current.actor)) return close();
      const request = new AbortController();
      pending = request;
      const loading: RingLogView = { ...current, result: { status: 'loading' } };
      publish(loading);
      const timeout = setTimeout(() => {
        if (pending !== request || view !== loading) return;
        pending = undefined;
        request.abort();
        publish({ ...loading, result: { status: 'failed', errorKey: 'log.timedOut' } });
      }, 30_000);
      request.signal.addEventListener('abort', () => clearTimeout(timeout), { once: true });
      let result: Result;
      try {
        const entries = await fetchLog(current.node.id, current.filters, request.signal);
        result = { status: 'ready', entries };
      } catch (error) {
        const errorKey = error instanceof InvalidLog ? 'log.invalid'
          : isApiClientError(error) && error.code === 'NOT_FOUND' ? 'log.disconnected' : nodeErrorKey(error);
        result = { status: 'failed', errorKey };
      } finally {
        clearTimeout(timeout);
      }
      if (pending !== request || view !== loading) return;
      pending = undefined;
      if (!authorized(current.actor)) return close();
      publish({ ...loading, result });
    },
  };
}
