import type { QueryClient } from '@tanstack/react-query';
import type { MeResponse } from '../../auth/authApi';
import { ME_QUERY_KEY, type SessionContextValue } from '../../auth/useSession';
import { isUuid, NIL_UUID } from '../routeForm';
import { grantPolicyActor } from '../useGrantPolicyChoice';

export type SetupTask = 'grant' | 'rule';
interface Receipt {
  ticket: string;
  operator: string;
  task: SetupTask;
  workspaceId: string;
  expires: number;
}

// Keep one handoff per running panel. Browser history carries only an opaque
// reference. A URL, a previous visit or a reload cannot select a workspace.
const pending = new WeakMap<QueryClient, Receipt>();

export function setupOperator(session: SessionContextValue) {
  return session.status === 'authenticated' && session.error == null && session.me?.role === 'super_admin'
    ? grantPolicyActor(session.me) : null;
}

export function currentOperator(client: QueryClient, operator: string) {
  const state = client.getQueryState<MeResponse>(ME_QUERY_KEY);
  return state?.status === 'success' && state.error == null && state.data?.role === 'super_admin'
    && grantPolicyActor(state.data) === operator;
}

export function canSetupWorkspace(client: QueryClient, operator: string, workspaceId: string) {
  const own = client.getQueryData<MeResponse>(ME_QUERY_KEY)?.tenant_id;
  return currentOperator(client, operator) && typeof workspaceId === 'string' && isUuid(workspaceId)
    && workspaceId !== NIL_UUID && workspaceId === workspaceId.trim()
    && workspaceId.toLowerCase() !== own?.toLowerCase();
}

export function prepareSetup(client: QueryClient, operator: string, workspaceId: string, task: SetupTask) {
  if (!canSetupWorkspace(client, operator, workspaceId)) return null;
  const ticket = crypto.getRandomValues(new Uint32Array(4)).join('-');
  pending.set(client, { operator, task, ticket, workspaceId, expires: Date.now() + 60_000 });
  return { workspaceSetup: ticket };
}

export function readSetup(client: QueryClient, operator: string | null, ticket: unknown) {
  const receipt = pending.get(client);
  return receipt && receipt.ticket === ticket && receipt.expires > Date.now() && operator
    && receipt.operator === operator && currentOperator(client, operator) ? receipt : null;
}

export function retireSetup(client: QueryClient, ticket: unknown) {
  if (pending.get(client)?.ticket === ticket) pending.delete(client);
}
