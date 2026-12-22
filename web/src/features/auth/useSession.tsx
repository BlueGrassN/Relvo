import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  type ReactNode,
} from 'react';
import {
  fetchCapabilities,
  fetchMe,
  isUnauthorizedError,
  loginRequest,
  logoutRequest,
  type LoginRequest,
  type MeResponse,
} from './authApi';

export const ME_QUERY_KEY = ['auth', 'me'] as const;
export const CAPABILITIES_QUERY_KEY = ['auth', 'capabilities'] as const;

export type SessionStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'error';

export interface SessionContextValue {
  status: SessionStatus;
  me: MeResponse | null;
  /** Raw error from the me query (typed `ApiClientError` when the server answered). */
  error: unknown;
  /** True when a `me` refetch answered 401 — a live session that expired/was revoked. */
  sessionExpired: boolean;
  /** True once a session succeeded this mount — distinguishes boot-401 from expiry-401. */
  hasHadSession: boolean;
  /** Granted capability strings; fail-closed `[]` on fetch error/absence. */
  capabilities: readonly string[];
  login: (input: LoginRequest) => Promise<MeResponse>;
  logout: () => Promise<void>;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export interface SessionDerivation {
  status: SessionStatus;
  authenticated: boolean;
  /** True when the me query is in error state with a typed 401. */
  sessionExpired: boolean;
}

/**
 * Pure session-state derivation (unit-tested). React Query retains
 * cached `data` across a failed refetch, so a 401 after a successful
 * boot must override the cached user (`sessionExpired`) or the guard
 * would keep a revoked shell alive. Non-401 errors never collapse an
 * authenticated session, and at boot they surface as `'error'`
 * (distinguishable from a 401's `'unauthenticated'`) via `status`.
 */
export function deriveSessionStatus(input: {
  data: MeResponse | undefined;
  isPending: boolean;
  isError: boolean;
  error: unknown;
}): SessionDerivation {
  const sessionExpired = input.isError && isUnauthorizedError(input.error);
  const authenticated = input.data !== undefined && !sessionExpired;
  const status: SessionStatus = input.isPending
    ? 'loading'
    : authenticated
      ? 'authenticated'
      : sessionExpired
        ? 'unauthenticated'
        : input.isError
          ? 'error'
          : 'unauthenticated';
  return { status, authenticated, sessionExpired };
}

/**
 * Session + capabilities state for the whole shell.
 *
 * - `GET /auth/me` runs once on mount (no retry: a 401 is an expected
 *   state, not a transient failure to hammer).
 * - `GET /capabilities` runs only after authentication succeeds
 *   (unless the host passes `capabilitiesOverride`, which wins
 *   verbatim — used by embedded applications and tests; `main.tsx` passes nothing).
 *   Fetch error/absence yields `[]` so capability-gated plugin UI
 *   hides (fail-closed, never a lock — see `app/plugins.ts`).
 * - Logout clears the query cache regardless of outcome: the httpOnly
 *   cookie is server-owned, and a failed network call must not strand
 *   the user in a dead shell.
 */
export function SessionProvider({
  capabilitiesOverride,
  children,
}: {
  capabilitiesOverride?: readonly string[];
  children: ReactNode;
}) {
  const queryClient = useQueryClient();
  const hasHadSessionRef = useRef(false);

  const meQuery = useQuery({
    queryKey: ME_QUERY_KEY,
    queryFn: fetchMe,
    retry: false,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (meQuery.data !== undefined) hasHadSessionRef.current = true;
  }, [meQuery.data]);

  const derivation = deriveSessionStatus({
    data: meQuery.data,
    isPending: meQuery.isPending,
    isError: meQuery.isError,
    error: meQuery.error,
  });
  const { authenticated, sessionExpired, status: sessionStatus } = derivation;

  const capabilitiesQuery = useQuery({
    queryKey: CAPABILITIES_QUERY_KEY,
    queryFn: fetchCapabilities,
    enabled: authenticated && capabilitiesOverride === undefined,
    retry: false,
    staleTime: 300_000,
  });

  const loginMutation = useMutation({
    mutationFn: loginRequest,
    onSuccess: (me) => {
      hasHadSessionRef.current = true;
      queryClient.setQueryData(ME_QUERY_KEY, me);
      void queryClient.invalidateQueries({ queryKey: CAPABILITIES_QUERY_KEY });
    },
  });

  const logoutMutation = useMutation({
    mutationFn: logoutRequest,
    onSettled: () => {
      queryClient.clear();
    },
  });

  const login = useCallback(
    (input: LoginRequest) => loginMutation.mutateAsync(input),
    [loginMutation],
  );
  const logout = useCallback(async () => {
    try {
      await logoutMutation.mutateAsync();
    } catch {
      // Cache already cleared in onSettled; navigation is the caller's job.
    }
  }, [logoutMutation]);

  const capabilities = useMemo<readonly string[]>(() => {
    if (capabilitiesOverride !== undefined) return capabilitiesOverride;
    return capabilitiesQuery.data?.capabilities ?? [];
  }, [capabilitiesOverride, capabilitiesQuery.data]);

  const value = useMemo<SessionContextValue>(
    () => ({
      status: sessionStatus,
      me: authenticated ? (meQuery.data ?? null) : null,
      error: meQuery.error,
      sessionExpired,
      hasHadSession: hasHadSessionRef.current,
      capabilities,
      login,
      logout,
    }),
    [sessionStatus, authenticated, sessionExpired, meQuery.data, meQuery.error, capabilities, login, logout],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionContextValue {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error('useSession must be used inside <SessionProvider>');
  return ctx;
}
