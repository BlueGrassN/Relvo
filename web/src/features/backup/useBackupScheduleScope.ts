import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import { useCallback, useMemo, useSyncExternalStore } from 'react';
import type { MeResponse } from '@/features/auth/authApi';
import { ME_QUERY_KEY, useSession } from '@/features/auth/useSession';
import { canManageSecurity } from '../auth/access';

function actorKey(me: MeResponse | null | undefined): string | null {
  if (!me?.user_id || !canManageSecurity(me)) return null;
  const scopes = Array.isArray(me.scopes) ? [...new Set(me.scopes)].sort() : null;
  return JSON.stringify([me.user_id, me.tenant_id ?? null, me.role, me.auth_method, scopes]);
}

function scopeTracker(client: QueryClient) {
  const cache = client.getQueryCache();
  const auth = () => {
    const query = cache.find<MeResponse>({ queryKey: ME_QUERY_KEY, exact: true });
    const state = query?.state;
    const key = state?.status === 'success' && state.error == null ? actorKey(state.data) : null;
    return key && query ? { key, query, errors: query.state.errorUpdateCount } : null;
  };
  let known = auth();
  let epoch = 0;
  return {
    getSnapshot: () => epoch,
    subscribe(notify: () => void) {
      const update = () => {
        const next = auth();
        if (known?.query === next?.query && known?.key === next?.key && known?.errors === next?.errors) return;
        known = next;
        epoch += 1;
        notify();
      };
      const stop = cache.subscribe((event) => {
        const key = event.query.queryKey;
        if ((event.type === 'added' || event.type === 'updated' || event.type === 'removed')
          && key.length === ME_QUERY_KEY.length && ME_QUERY_KEY.every((part, index) => part === key[index])) update();
      });
      update();
      return stop;
    },
    current(key: string, generation: number) {
      const live = auth();
      return !!live && !!known && live.key === key && live.query === known.query && live.errors === known.errors && generation === epoch;
    },
  };
}

/** Local provenance only. The config API stays global and the backend still authorizes it. */
export function useBackupScheduleScope() {
  const client = useQueryClient();
  const { status, error, me } = useSession();
  const actor = actorKey(me);
  const scope = useMemo(() => scopeTracker(client), [client]);
  const epoch = useSyncExternalStore(scope.subscribe, scope.getSnapshot, scope.getSnapshot);
  const current = useCallback((generation: number) => !!actor && scope.current(actor, generation), [actor, scope]);
  return { actor, epoch, current, authorized: status === 'authenticated' && error == null && current(epoch) };
}
