import { useQueryClient, type Query, type QueryCacheNotifyEvent, type QueryClient } from '@tanstack/react-query';
import { useLayoutEffect, useMemo, useRef, useSyncExternalStore } from 'react';
import { ADMIN_ROLES, type MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, type SessionContextValue } from '../auth/useSession';
import { listPolicies, type PageResponse, type QuotaPolicyResponse } from './routesApi';
import { matchesQuotaPage, quotaPageKey, useQuotaPagination, type QuotaView } from './useQuotaPagination';

type PolicyPage = PageResponse<QuotaPolicyResponse>;
type PolicyOption = Pick<QuotaPolicyResponse, 'id' | 'name'>;
type PolicyQuery = Query<PolicyPage>;

export interface GrantPolicyChoice {
  key: string | null;
  status: 'pending' | 'unconfirmed' | 'ready';
  options: readonly PolicyOption[] | undefined;
  current: () => readonly PolicyOption[] | undefined;
  ownsDraft: () => boolean;
  canWrite: () => boolean;
}

export function grantPolicyActor(me: MeResponse | null | undefined): string | null {
  if (!me || typeof me.user_id !== 'string' || !me.user_id || !ADMIN_ROLES.has(me.role)
    || typeof me.auth_method !== 'string' || !me.auth_method || (me.tenant_id != null && typeof me.tenant_id !== 'string')
    || !Array.isArray(me.scopes) || me.scopes.some((scope) => typeof scope !== 'string')) return null;
  return JSON.stringify([me.user_id, me.tenant_id ?? null, me.role, me.auth_method, [...new Set(me.scopes)].sort()]);
}

function pageOptions(page: PolicyPage | undefined, view: QuotaView): PolicyOption[] | undefined {
  if (!page || !matchesQuotaPage(page, view) || !page.items.every((item) => typeof item.name === 'string')) return undefined;
  return page.items.map(({ id, name }) => ({ id, name }));
}

function sameKey(key: readonly unknown[], expected: readonly string[]): boolean {
  return key.length === expected.length && expected.every((part, index) => key[index] === part);
}

interface AuthRead {
  query: Query<MeResponse>;
  actor: string;
  errors: number;
}

interface PolicyProof {
  query: PolicyQuery;
  view: QuotaView;
  auth: AuthRead;
  version: number;
}

type PendingRead = PolicyProof & { promise: Promise<PolicyPage>; options?: readonly PolicyOption[] };
type AcceptedRead = PolicyProof & { page: PolicyPage; options: readonly PolicyOption[] };

export function createGrantPolicyReader(client: QueryClient) {
  const cache = client.getQueryCache();
  const findPolicy = (view: QuotaView) => cache.find<PolicyPage>({ queryKey: quotaPageKey('picker', view), exact: true });
  const findAuth = () => cache.find<MeResponse>({ queryKey: ME_QUERY_KEY, exact: true });
  const authChecking = () => {
    const state = findAuth()?.state;
    return !!state && (state.fetchStatus !== 'idle' || state.isInvalidated);
  };
  const verified = (): AuthRead | null => {
    const query = findAuth();
    const state = query?.state;
    const actor = state?.status === 'success' && state.error == null ? grantPolicyActor(state.data) : null;
    return query && state && actor ? { query, actor, errors: state.errorUpdateCount } : null;
  };
  const isSameActor = (prior: AuthRead) => {
    const now = verified();
    return !!now && now.query === prior.query && now.actor === prior.actor && now.errors === prior.errors;
  };
  let pending: PendingRead | null = null;
  let accepted: AcceptedRead | null = null;
  const nominalActor = () => grantPolicyActor(client.getQueryData<MeResponse>(ME_QUERY_KEY));
  let lastActor = nominalActor();
  let wasChecking = authChecking();
  let actorEpoch = 0;
  let revision = 0;

  function observe(event: QueryCacheNotifyEvent, notify: () => void) {
    const pulse = () => { revision += 1; notify(); };
    const publish = (next: AcceptedRead | null) => {
      if (accepted === next) return;
      accepted = next;
      pulse();
    };
    if (sameKey(event.query.queryKey, ME_QUERY_KEY)) {
      if (event.type === 'added' || event.type === 'updated' || event.type === 'removed') {
        const checking = authChecking();
        const checkingChanged = checking !== wasChecking;
        wasChecking = checking;
        // Retire an identity even on a departure and return in one render batch.
        const actor = nominalActor();
        const switched = actor !== lastActor;
        if (switched) {
          lastActor = actor;
          actorEpoch += 1;
        }
        if (pending && !isSameActor(pending.auth)) pending = null;
        if (accepted && !isSameActor(accepted.auth)) publish(null);
        else if (switched || checkingChanged) pulse();
      }
      return;
    }
    // Other pages, the policy cards and the portal never confer a proof.
    if (event.query !== pending?.query && event.query !== accepted?.query) return;
    if (event.type === 'updated' && event.action.type === 'success') {
      const read = pending;
      pending = null;
      const query = read && findPolicy(read.view);
      const expected = read?.options;
      // Structural sharing may retain an equal page. Certify the actual successful
      // admin request and cache revision, not an equal object from another writer.
      if (event.action.manual || !read || !expected || !query || query !== event.query || query !== read.query
        || query.promise !== read.promise || query.state.dataUpdateCount !== read.version + 1 || !isSameActor(read.auth)) {
        publish(null);
        return;
      }
      const page = query.state.data;
      const options = pageOptions(page, read.view);
      if (page && options && options.length === expected.length && options.every((item, index) => (
        item.id === expected[index].id && item.name === expected[index].name
      ))) {
        publish({ query, view: read.view, auth: read.auth, version: query.state.dataUpdateCount, page, options });
      } else {
        publish(null);
      }
    } else if (event.type === 'removed' || (event.type === 'updated'
      && (event.action.type === 'fetch' || event.action.type === 'error' || event.action.type === 'invalidate'
        || event.action.type === 'setState'))) {
      pending = null;
      publish(null);
    }
  }

  return {
    getSnapshot: () => revision,
    getActorEpoch: () => actorEpoch,
    authChecking,
    subscribe: (notify: () => void) => cache.subscribe((event) => observe(event, notify)),
    async read(view: QuotaView, signal?: AbortSignal) {
      const { scope, page: requested, per_page } = view;
      const query = findPolicy(view);
      const promise = query?.promise;
      const auth = verified();
      const attempt: PendingRead | null = scope.epoch === actorEpoch && auth && auth.actor === scope.actor
        && query && promise && query.state.fetchStatus === 'fetching'
        ? { query, promise, view, auth, version: query.state.dataUpdateCount } : null;
      pending = attempt;
      accepted = null;
      const page = await listPolicies({ page: requested, per_page }, signal);
      if (attempt && pending === attempt && findPolicy(view) === attempt.query && attempt.query.promise === attempt.promise
        && attempt.query.state.fetchStatus === 'fetching' && isSameActor(attempt.auth)) {
        attempt.options = pageOptions(page, view);
      }
      return page;
    },
    current(view: QuotaView | null): readonly PolicyOption[] | undefined {
      if (!accepted || !view || accepted.view !== view || view.scope.epoch !== actorEpoch
        || accepted.auth.query.state.fetchStatus !== 'idle' || accepted.auth.query.state.isInvalidated || !isSameActor(accepted.auth)) return undefined;
      const query = findPolicy(view);
      const state = query?.state;
      return query === accepted.query && state?.status === 'success' && state.fetchStatus === 'idle'
        && !state.isInvalidated && state.dataUpdateCount === accepted.version && state.data === accepted.page
        ? accepted.options : undefined;
    },
  };
}

export function useGrantPolicyChoice(session: SessionContextValue, workspaceId?: string) {
  const client = useQueryClient();
  const candidate = session.status === 'authenticated' && session.error == null ? grantPolicyActor(session.me) : null;
  const actor = candidate && grantPolicyActor(client.getQueryData<MeResponse>(ME_QUERY_KEY)) === candidate ? candidate : null;
  const reader = useMemo(() => createGrantPolicyReader(client), [client]);
  useSyncExternalStore(reader.subscribe, reader.getSnapshot, reader.getSnapshot);
  const epoch = reader.getActorEpoch();
  // Policies are global. An administrator without a selected workspace
  // can maintain them, but cannot issue a grant without its workspace.
  const scope = useMemo(() => actor ? { actor, workspaceId, epoch } : null, [actor, workspaceId, epoch]);
  const active = useRef<typeof scope>(null);
  useLayoutEffect(() => {
    active.current = scope;
    return () => { active.current = null; };
  }, [scope]);
  const { query, pager, view } = useQuotaPagination('picker', workspaceId ? scope : null, reader.read);
  const options = !query.isPlaceholderData ? reader.current(view) : undefined;
  const ownsDraft = () => !!scope && active.current === scope && scope.epoch === reader.getActorEpoch()
    && grantPolicyActor(client.getQueryData<MeResponse>(ME_QUERY_KEY)) === scope.actor;
  const canWrite = () => {
    const state = client.getQueryState(ME_QUERY_KEY);
    return ownsDraft() && state?.status === 'success' && state.fetchStatus === 'idle' && !state.isInvalidated;
  };
  const waiting = query.isPending || query.fetchStatus !== 'idle' || reader.authChecking();
  const choice: GrantPolicyChoice = {
    key: scope ? JSON.stringify([scope.actor, scope.workspaceId, scope.epoch]) : null,
    status: options ? 'ready' : waiting ? 'pending' : 'unconfirmed',
    options,
    current: () => canWrite() && pager.current() ? reader.current(view) : undefined,
    ownsDraft,
    canWrite,
  };
  return { scope, picker: pager, grantPolicyChoice: choice };
}
