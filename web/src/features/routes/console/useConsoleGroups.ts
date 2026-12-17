import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import type { SessionContextValue } from '../../auth/useSession';
import { listGroups } from '../routesApi';
import { useRouteGroups } from '../wizardDraft';
import { inventoryPages, MAX_GROUPS } from './inventory';
import type { useOperatorScope } from './useOperatorScope';

// The import picker, portal and batch toolbar share a single-page directory.
// Continue the authorized read in a separate, workspace-scoped query so that
// a partial or unrelated cached page never authorizes a tunnel path.
export function useConsoleGroups(scope: ReturnType<typeof useOperatorScope>, session: SessionContextValue, workspaceId?: string) {
  const primary = useRouteGroups(session, workspaceId, scope.authorized);
  const page = primary.query.data;
  const more = !!page && page.total > page.items.length;
  const extra = useQuery({
    queryKey: ['node-groups', 'routes', scope.key, primary.query.dataUpdatedAt],
    queryFn: ({ signal }) => inventoryPages(index =>
      index === 1 && page ? Promise.resolve(page) : listGroups({ page: index }), MAX_GROUPS, signal),
    enabled: primary.previewAllowed && more,
    gcTime: 0,
    retry: false,
  });
  const previewAllowed = primary.previewAllowed && (!more ||
    (extra.isSuccess && !extra.isPlaceholderData && extra.fetchStatus === 'idle'));
  const groups = useMemo(() => {
    if (!scope.authorized) return [];
    if (more && previewAllowed) return extra.data?.items ?? [];
    return page?.items ?? [];
  }, [scope, more, previewAllowed, extra.data, page]);
  const verifiedGroups = useMemo(() => previewAllowed ? groups : [], [previewAllowed, groups]);
  const failed = primary.query.isError || (more && extra.isError);
  return {
    groups, verifiedGroups, previewAllowed,
    groupsQueryFn: primary.queryFn,
    loadingGroups: primary.query.isFetching || (more && extra.isFetching),
    retryGroups: failed ? () => void primary.query.refetch() : undefined,
  };
}
