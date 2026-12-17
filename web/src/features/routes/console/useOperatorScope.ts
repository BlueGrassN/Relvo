import { useCallback, useMemo, useState } from 'react';
import { canOpenPage } from '../../../app/pageAccess';
import type { SessionContextValue } from '../../auth/useSession';
import { ingressMembershipActor } from '../routeIngressPin';

export function useOperatorScope(session: SessionContextValue, workspace?: string) {
  const authorized = session.status === 'authenticated' && session.error == null && canOpenPage('/routes', session.me, []);
  const key = JSON.stringify([authorized && ingressMembershipActor(session.me), workspace]);
  // An account that returns after a switch gets a new identity as well.
  return useMemo(() => ({ key, authorized }), [key, authorized]);
}

export function useOperatorDraft<T>(scope: ReturnType<typeof useOperatorScope>, initial?: T) {
  const [state, setState] = useState<{ owner: typeof scope; value: T } | null>(() =>
    scope.authorized && initial !== undefined ? { owner: scope, value: initial } : null);
  const update = useCallback((next: T | null) => {
    setState(next === null ? null : { owner: scope, value: next });
  }, [scope]);
  return [scope.authorized && state?.owner === scope ? state.value : null, update] as const;
}
