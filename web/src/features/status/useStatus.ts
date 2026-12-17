import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import type { MeResponse } from '../auth/authApi';
import { ME_QUERY_KEY } from '../auth/useSession';
import {
  createAnnouncement,
  deleteAnnouncement,
  fetchPublicStatus,
  listAnnouncements,
  statusKeys,
  updateAnnouncement,
  STATUS_POLL_INTERVAL_MS,
  type AnnouncementCreateRequest,
  type AnnouncementUpdateRequest,
} from './statusApi';

/**
 * React Query hooks for the status feature. The public payload polls
 * every 30s (server `Cache-Control: max-age=30`); polls pause on a
 * hidden tab (React Query default) and the page ALSO derives a stale
 * badge from `generated_at`, so a paused/background tab never shows
 * silently old data as fresh. No SSE: the authenticated Plane-B
 * stream must not serve this public page.
 */
export function usePublicStatus() {
  return useQuery({
    queryKey: statusKeys.public,
    queryFn: fetchPublicStatus,
    refetchInterval: STATUS_POLL_INTERVAL_MS,
  });
}

/**
 * Authenticated announcements list (pinned-first server-side). A 401
 * surfaces as a query error — the page renders an honest empty/error
 * panel instead of redirecting (public variant must not bounce to
 * login).
 */
export function useAnnouncements(management: AnnouncementManagementRead | null = null) {
  const queryClient = useQueryClient();
  return useQuery<AnnouncementsPage>(management ? announcementManagementOptions(queryClient, management) : {
    queryKey: statusKeys.announcements,
    queryFn: () => listAnnouncements({ page: 1, per_page: 50 }),
  });
}

export interface AnnouncementManagementRead {
  readonly actorKey: string;
  readonly openingId: string;
  readonly page: number;
  readonly ticket: symbol;
}
const MANAGEMENT_PAGE_SIZE = 50;
const MAX_MANAGEMENT_PAGE = 0xffff_ffff; // Backend PageQuery.page is u32.
type AnnouncementsPage = Awaited<ReturnType<typeof listAnnouncements>> & { managementTicket?: symbol };

export function announcementAdminKey(me: MeResponse | null | undefined): string | null {
  return me?.role === 'super_admin' && typeof me.user_id === 'string' && me.user_id.trim()
    ? JSON.stringify([me.user_id, me.tenant_id ?? null, me.auth_method, me.scopes]) : null;
}

export function isAnnouncementAdminCurrent(queryClient: QueryClient, actorKey: string): boolean {
  const current = queryClient.getQueryState<MeResponse>(ME_QUERY_KEY);
  return current?.status === 'success' && current.error == null && announcementAdminKey(current.data) === actorKey;
}

function managementKey(read: AnnouncementManagementRead) {
  return [...statusKeys.announcements, 'management', read.actorKey, read.openingId, read.page] as const;
}

function isManagementPageNumber(page: number): boolean {
  return Number.isInteger(page) && page >= 1 && page <= MAX_MANAGEMENT_PAGE;
}

function acceptedManagementQuery(queryClient: QueryClient, read: AnnouncementManagementRead) {
  if (!isManagementPageNumber(read.page)) return undefined;
  const current = queryClient.getQueryState<AnnouncementsPage>(managementKey(read));
  const page = current?.data;
  return current?.status === 'success' && page && page.managementTicket === read.ticket
    && page.page === read.page && page.per_page === MANAGEMENT_PAGE_SIZE ? current : undefined;
}

export function isAnnouncementManagementCurrent(queryClient: QueryClient, read: AnnouncementManagementRead): boolean {
  return acceptedManagementQuery(queryClient, read) !== undefined;
}

export function hasNextAnnouncementManagementPage(queryClient: QueryClient, read: AnnouncementManagementRead): boolean {
  const current = acceptedManagementQuery(queryClient, read);
  const total = current?.data?.total;
  return current?.fetchStatus === 'idle' && read.page < MAX_MANAGEMENT_PAGE && typeof total === 'number'
    && Number.isSafeInteger(total) && total > read.page * MANAGEMENT_PAGE_SIZE;
}

export function announcementManagementOptions(queryClient: QueryClient, read: AnnouncementManagementRead) {
  const requireActor = () => {
    if (!isAnnouncementAdminCurrent(queryClient, read.actorKey)) throw new Error('Announcement administration changed');
  };
  // A sub-key preserves the existing post-mutation invalidation, without
  // sharing data with the default or portal announcement reads.
  return {
    queryKey: managementKey(read),
    queryFn: async ({ signal }: { signal: AbortSignal }) => {
      requireActor();
      if (!isManagementPageNumber(read.page)) {
        throw new Error('Invalid announcement management page');
      }
      const page = await listAnnouncements({ page: read.page, per_page: MANAGEMENT_PAGE_SIZE, include_inactive: true });
      // The adapter does not abort transport. Do not keep a retired result.
      signal.throwIfAborted();
      requireActor();
      if (!Array.isArray(page?.items) || page.page !== read.page
        || page.per_page !== MANAGEMENT_PAGE_SIZE || page.items.length > MANAGEMENT_PAGE_SIZE) {
        throw new Error('Unexpected announcement management page');
      }
      return { ...page, managementTicket: read.ticket };
    },
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    refetchInterval: false,
  } as const;
}

export function useAnnouncementMutations() {
  const queryClient = useQueryClient();
  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: statusKeys.announcements });
  const create = useMutation({
    mutationFn: (body: AnnouncementCreateRequest) => createAnnouncement(body),
    onSuccess: invalidate,
  });
  const update = useMutation({
    mutationFn: (input: { id: string; body: AnnouncementUpdateRequest }) =>
      updateAnnouncement(input.id, input.body),
    onSuccess: invalidate,
  });
  const remove = useMutation({
    mutationFn: (id: string) => deleteAnnouncement(id),
    onSuccess: invalidate,
  });
  return { create, update, remove };
}
