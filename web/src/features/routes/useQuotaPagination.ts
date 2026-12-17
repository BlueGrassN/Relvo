import { useQuery } from '@tanstack/react-query';
import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { PageResponse } from './routesApi';

export interface QuotaScope {
  actor: string;
  workspaceId: string | undefined;
  epoch: number;
}

export interface QuotaView {
  scope: QuotaScope;
  page: number;
  per_page: number;
}

type List = 'grants' | 'policies' | 'picker';

export interface QuotaPager {
  list: List;
  page: number;
  pages: number;
  total?: number;
  error?: unknown;
  reload: () => void;
  go: (page: number) => void;
  current: () => boolean;
}

export function quotaPageKey(list: List, view: QuotaView | null) {
  const resource = list === 'grants' ? 'quota-grants' : 'quota-policies';
  return [resource, 'admin', list, view?.scope, view?.page, view?.per_page] as const;
}

export function matchesQuotaPage<T extends { id: string }>(data: PageResponse<T>, view: QuotaView): boolean {
  if (data?.page !== view.page || data.per_page !== view.per_page || !Number.isSafeInteger(data.total)
    || data.total < 0 || !Array.isArray(data.items) || data.items.length > view.per_page) return false;
  const seen = new Set<string>();
  for (const row of data.items) {
    if (typeof row?.id !== 'string' || !row.id.trim() || seen.has(row.id)) return false;
    if (view.scope.workspaceId && 'workspace_id' in row && row.workspace_id !== view.scope.workspaceId) return false;
    seen.add(row.id);
  }
  const offset = (view.page - 1) * view.per_page;
  return data.items.length ? offset + data.items.length <= data.total : offset >= data.total;
}

/** Only the requested page is observed. The scope object changes even on a
 * return to the original actor/workspace, so no previous navigation resumes. */
export function useQuotaPagination<T extends { id: string }>(
  list: List, scope: QuotaScope | null, read: (view: QuotaView, signal: AbortSignal) => Promise<PageResponse<T>>,
) {
  const [selection, select] = useState<{ scope: QuotaScope; page: number } | null>(null);
  const page = selection?.scope === scope ? selection.page : 1;
  const view = useMemo(() => scope ? { scope, page, per_page: list === 'picker' ? 50 : 10 } : null, [scope, page, list]);
  const active = useRef<QuotaView | null>(null);
  const query = useQuery({
    queryKey: quotaPageKey(list, view),
    enabled: view !== null,
    queryFn: ({ signal }) => {
      if (!view) throw new Error('Missing administrator');
      return read(view, signal);
    },
    retry: false,
    gcTime: 0,
    staleTime: 0,
  });
  const received = query.isSuccess && !query.isPlaceholderData;
  const data = view && received && matchesQuotaPage(query.data, view) ? query.data : null;
  const pages = data ? Math.max(1, Math.min(0xffff_ffff, Math.ceil(data.total / data.per_page))) : page;
  // A deletion can empty the tail. Wait for a settled response and jump
  // directly to the server's new last page, even if several pages vanished.
  const retreat = data && page > pages && query.fetchStatus === 'idle';
  useLayoutEffect(() => {
    active.current = view;
    if (view && retreat) select({ scope: view.scope, page: pages });
    return () => { active.current = null; };
  }, [view, retreat, pages]);

  const current = () => !!view && active.current === view;
  const pager: QuotaPager = {
    list, page, pages, total: data?.total, current,
    error: query.isError ? query.error : received && !data ? new Error('Unexpected quota page') : undefined,
    reload: () => { if (current()) void query.refetch(); },
    go: (next) => {
      if (!view || !current() || !Number.isInteger(next) || next === page || next < 1 || next > pages) return;
      // Retire in-flight pre-write checks as soon as navigation is requested.
      active.current = null;
      select({ scope: view.scope, page: next });
    },
  };
  return { view, pager, query, items: data?.items ?? [] };
}
