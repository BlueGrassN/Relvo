import { useCallback, useMemo, useSyncExternalStore } from 'react';
import { useQuery, useQueryClient, type Query, type QueryClient } from '@tanstack/react-query';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY, type SessionContextValue } from '../auth/useSession';
import type { RouteFormState } from './routeForm';
import { membershipRows } from './console/inventory';
import { isUuid } from './routeValidate';
import { listGroupMembers, type NodeGroupMemberDto, type NodeGroupResponse } from './routesApi';

type PinDraft = Pick<RouteFormState, 'workspace_id' | 'ingress_group_id' | 'pinned_ingress_node_id'>;
export type IngressPinCheck = (draft: PinDraft) => boolean;
type Scope = { actor: string; workspace: string; batch: string };
type MemberKey = readonly ['group-members', string, number?];

export function ingressMembershipActor(me: MeResponse | null | undefined): string | null {
  return me?.user_id ? JSON.stringify([me.user_id, me.tenant_id ?? null, me.role, me.auth_method, me.scopes]) : null;
}

function uuidKey(id: string): string | null {
  return isUuid(id) ? id.trim().toLowerCase() : null;
}

function verifiedActor(queryClient: QueryClient, actor: string) {
  const query = queryClient.getQueryCache().find<MeResponse>({ queryKey: ME_QUERY_KEY, exact: true });
  const state = query?.state;
  return query && state?.status === 'success' && state.error == null && ingressMembershipActor(state.data) === actor
    ? { query, count: state.dataUpdateCount, errors: state.errorUpdateCount } : null;
}

type AuthRead = NonNullable<ReturnType<typeof verifiedActor>>;
function sameActorRead(before: AuthRead, after: AuthRead | null): boolean {
  return after !== null && before.query === after.query && before.count === after.count && before.errors === after.errors;
}

async function readMembership(
  groups: readonly Pick<NodeGroupResponse, 'id'>[],
  confirm: (id: string, members: NodeGroupMemberDto[]) => void,
  live?: () => boolean,
) {
  return membershipRows(groups, async id => {
    let members: NodeGroupMemberDto[];
    try {
      members = await listGroupMembers(id);
    } catch {
      return []; // Failure yields no billing rows, but is not a successful empty group.
    }
    if (!Array.isArray(members)) return [];
    confirm(id, members);
    return members;
  }, live);
}

function confirmedNodes(group: string, members: NodeGroupMemberDto[]): Set<string> | null {
  const nodes = new Set<string>();
  for (const member of members) {
    const node = typeof member?.node_id === 'string' ? uuidKey(member.node_id) : null;
    if (!node || typeof member.group_id !== 'string' || uuidKey(member.group_id) !== group) return null;
    nodes.add(node);
  }
  return nodes;
}

type MemberQuery = Query<NodeGroupMemberDto[]>;
type PendingRead = {
  scope: Scope;
  auth: AuthRead;
  promise: Promise<NodeGroupMemberDto[]>;
  version: number;
  invalidated: boolean;
  confirmed: Map<string, ReadonlySet<string>>;
};

export function createIngressMembershipRead(queryClient: QueryClient) {
  const cache = queryClient.getQueryCache();
  const find = (key: MemberKey) => cache.find<NodeGroupMemberDto[]>({ queryKey: key, exact: true });
  const pending = new WeakMap<MemberQuery, PendingRead>();
  const evidence = new WeakMap<NodeGroupMemberDto[], {
    query: MemberQuery; scope: Scope; auth: AuthRead; version: number; confirmed: ReadonlyMap<string, ReadonlySet<string>>;
  }>();
  const listeners = new Set<() => void>();
  let revision = 0;
  const publish = () => {
    revision += 1;
    listeners.forEach((notify) => notify());
  };
  const retire = (query: MemberQuery) => {
    const waiting = pending.delete(query);
    const data = query.state.data;
    const completed = data !== undefined && evidence.get(data)?.query === query && evidence.delete(data);
    if (waiting || completed) publish();
  };
  const isLive = (query: MemberQuery, read: PendingRead) => (
    cache.get<NodeGroupMemberDto[]>(query.queryHash) === query && pending.get(query) === read
    && query.promise === read.promise && query.state.fetchStatus === 'fetching'
    && query.state.dataUpdateCount === read.version && query.state.isInvalidated === read.invalidated
    && sameActorRead(read.auth, verifiedActor(queryClient, read.scope.actor))
  );

  return {
    getSnapshot: () => revision,
    subscribe(key: MemberKey, notify: () => void) {
      listeners.add(notify);
      const unsubscribe = cache.subscribe((event) => {
        const observed = event.query.queryKey;
        if (observed.length !== key.length || key.some((part, i) => part !== observed[i])) return;
        // A superseded read must not restore evidence through cache rollback or an equal array.
        if (event.type === 'removed' || (event.type === 'updated' && (
          event.action.type === 'fetch' || event.action.type === 'invalidate'
          || (event.action.type === 'success' && event.action.manual)
        ))) retire(event.query);
      });
      return () => { listeners.delete(notify); unsubscribe(); };
    },
    async read(groups: readonly Pick<NodeGroupResponse, 'id'>[], key: MemberKey, scope: Scope | null, signal?: AbortSignal) {
      const query = find(key);
      if (query) retire(query);
      const auth = scope && scope.batch === key[1] ? verifiedActor(queryClient, scope.actor) : null;
      // Query assigns the current retryer's promise before calling this reader.
      const promise = query?.promise;
      const read: PendingRead | null = query && promise && scope && auth && query.state.fetchStatus === 'fetching'
        ? { scope, auth, promise, version: query.state.dataUpdateCount, invalidated: query.state.isInvalidated, confirmed: new Map() }
        : null;
      if (query && read) {
        const finish = () => pending.get(query) === read && pending.delete(query);
        pending.set(query, read);
        void read.promise.then(finish, () => { if (finish()) publish(); });
      }
      const members = await readMembership(groups, (id, rows) => {
        if (!query || !read || !isLive(query, read)) return;
        const group = uuidKey(id);
        const nodes = group ? confirmedNodes(group, rows) : null;
        if (group && nodes) {
          read.confirmed.set(group, nodes);
          publish(); // A confirmed group is usable while unrelated reads are still pending.
        }
      }, query && read ? () => !signal?.aborted && isLive(query, read) : undefined);
      if (query && read && isLive(query, read)) {
        // After the batch settles, only the exact array accepted by this cache update may be used.
        evidence.set(members, { query, scope: read.scope, auth: read.auth, version: read.version + 1, confirmed: read.confirmed });
      }
      return members;
    },
    accepted(key: MemberKey, scope: Scope | null, members: NodeGroupMemberDto[]) {
      const query = find(key);
      const read = evidence.get(members);
      return !!scope && !!query && read?.query === query && read.scope === scope && query.state.status === 'success'
        && query.state.fetchStatus === 'idle' && !query.state.isInvalidated && query.state.data === members
        && read.version === query.state.dataUpdateCount && sameActorRead(read.auth, verifiedActor(queryClient, scope.actor))
        && read.confirmed.size === scope.batch.split(',').length
        && members.every(m => read.confirmed.get(m?.group_id)?.has(m.node_id));
    },
    excludesPin(key: MemberKey, scope: Scope | null, draft: PinDraft): boolean {
      if (!scope || scope.batch !== key[1] || uuidKey(draft.workspace_id) !== scope.workspace) return false;
      const group = uuidKey(draft.ingress_group_id);
      const node = uuidKey(draft.pinned_ingress_node_id);
      const query = find(key);
      if (!group || !node || !query) return false;
      const active = pending.get(query);
      if (active && active.scope === scope && isLive(query, active)) return active.confirmed.get(group)?.has(node) === false;
      const current = query.state;
      if (current.status !== 'success' || current.fetchStatus !== 'idle' || current.isInvalidated || !current.data) return false;
      const read = evidence.get(current.data);
      return !!read && read.query === query && read.scope === scope && read.version === current.dataUpdateCount
        && sameActorRead(read.auth, verifiedActor(queryClient, scope.actor)) && read.confirmed.get(group)?.has(node) === false;
    },
  };
}

const directoryKey = ['node-groups'] as const;

// SessionContext and directory rows can keep their old identities when a
// refetch succeeds with equal data. Observe the cache state transitions too.
function useReadState<T>(client: QueryClient, key: readonly string[]) {
  const subscribe = useCallback((notify: () => void) => client.getQueryCache().subscribe(event => {
    if (event.type !== 'added' && event.type !== 'updated' && event.type !== 'removed') return;
    const observed = event.query.queryKey;
    if (observed.length === key.length && key.every((part, index) => observed[index] === part)) notify();
  }), [client, key]);
  const snapshot = () => client.getQueryState<T>(key);
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}

let nextRead = 0;

// A scope must not join a request that began under a different scope,
// including after a quick disconnect/re-entry with the very same group IDs.
function useMembershipScope(
  client: QueryClient, groups: readonly NodeGroupResponse[], actor: string | null,
  workspace: string | null,
) {
  const auth = useReadState<MeResponse>(client, ME_QUERY_KEY);
  const directory = useReadState(client, directoryKey);
  return useMemo(() => {
    if (!actor || !workspace || !groups.length || auth?.fetchStatus !== 'idle' || auth.status !== 'success'
        || ingressMembershipActor(auth.data) !== actor || directory?.fetchStatus !== 'idle' || directory.status !== 'success') return null;
    return { actor, workspace, batch: groups.map(group => group.id).join(','), generation: ++nextRead };
  }, [actor, workspace, groups, auth, directory]);
}

export function useRouteIngressMembers(groups: readonly NodeGroupResponse[], session: SessionContextValue, workspaceId?: string) {
  const queryClient = useQueryClient();
  const actor = session.status === 'authenticated' && session.error == null ? ingressMembershipActor(session.me) : null;
  const workspace = uuidKey(workspaceId ?? '');
  const scope = useMembershipScope(queryClient, groups, actor, workspace);
  const key = useMemo<MemberKey>(() => ['group-members', scope?.batch ?? '', scope?.generation], [scope]);
  const reader = useMemo(() => createIngressMembershipRead(queryClient), [queryClient]);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => reader.read(groups, key, scope, signal),
    // Refresh after the directory has been verified, never race its focus
    // request. Keep prefix invalidation without sharing the portal's batch.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    gcTime: 0,
    structuralSharing: false,
    notifyOnChangeProps: ['data', 'status', 'fetchStatus'],
    enabled: scope !== null,
  });
  const subscribe = useCallback((notify: () => void) => reader.subscribe(key, notify), [reader, key]);
  useSyncExternalStore(subscribe, reader.getSnapshot, reader.getSnapshot);
  const complete = query.data && reader.accepted(key, scope, query.data);
  const pending = groups.length > 0 && (!scope || query.fetchStatus === 'fetching');
  return {
    pending,
    failed: groups.length > 0 && !pending && !complete,
    members: complete ? query.data : [],
    pinOutsideGroup: (draft: PinDraft) => reader.excludesPin(key, scope, draft),
  };
}
