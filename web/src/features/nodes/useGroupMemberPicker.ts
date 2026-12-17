import { useQuery, useQueryClient, type QueryState } from '@tanstack/react-query';
import { useRef, useState } from 'react';
import { listNodes, type NodeResponse } from './api';

const PAGE_SIZE = 200;
const MAX_PAGE = 0xffff_ffff;

export type NodeChoice = Pick<NodeResponse, 'id' | 'name' | 'status' | 'tunnel_endpoint'>;

export interface GroupMemberPickerRead {
  page: number;
  q: string;
  sequence: number;
  ticket: symbol;
}

interface PickerPage {
  page: number;
  total: number | null;
  items: NodeChoice[];
  ticket: symbol;
}

function isPageNumber(page: number): boolean {
  return Number.isInteger(page) && page >= 1 && page <= MAX_PAGE;
}

export function groupMemberPickerOptions(groupId: string, openingId: string, read: GroupMemberPickerRead) {
  return {
    // Keep the existing nodes invalidation prefix, but never take another opening's or page's data.
    queryKey: ['nodes', 'picker', groupId, openingId, read.sequence, read.page, read.q] as const,
    queryFn: async (): Promise<PickerPage> => {
      if (!isPageNumber(read.page)) throw new Error('Invalid node picker page');
      // No transport signal: Strict Mode may resubscribe while this request is still in flight.
      const result = await listNodes({ page: read.page, per_page: PAGE_SIZE, q: read.q || undefined });
      if (!Array.isArray(result?.items) || result.page !== read.page
        || result.per_page !== PAGE_SIZE || result.items.length > PAGE_SIZE) {
        throw new Error('Unexpected node picker page');
      }
      const items: NodeChoice[] = [];
      const ids = new Set<string>();
      for (const node of result.items) {
        if (typeof node?.id !== 'string' || !node.id.trim() || typeof node.name !== 'string' || ids.has(node.id)) {
          throw new Error('Unexpected node picker item');
        }
        items.push({ id: node.id, name: node.name, status: node.status, tunnel_endpoint: node.tunnel_endpoint });
        ids.add(node.id);
      }
      const total = Number.isSafeInteger(result.total) && result.total >= 0 ? result.total : null;
      return { page: read.page, total, items, ticket: read.ticket };
    },
    retry: false,
    retryOnMount: false,
    gcTime: 0,
    refetchOnMount: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    refetchInterval: false,
  } as const;
}

type PickerState = Pick<QueryState<PickerPage>, 'status' | 'fetchStatus' | 'data'>;

export function acceptGroupMemberPickerPage(state: PickerState | undefined, read: GroupMemberPickerRead) {
  const page = state?.data;
  return state?.status === 'success' && state.fetchStatus === 'idle' && page && page.ticket === read.ticket
    && page.page === read.page ? page : undefined;
}

export function hasNextGroupMemberPickerPage(page: PickerPage | undefined): boolean {
  return !!page && page.page < MAX_PAGE && page.total !== null && page.total > page.page * PAGE_SIZE;
}

export function useGroupMemberPicker(groupId: string, openingId: string) {
  const client = useQueryClient();
  const [draft, setDraft] = useState('');
  const [read, setRead] = useState<GroupMemberPickerRead>(() => ({ page: 1, q: '', sequence: 0, ticket: Symbol() }));
  const latest = useRef(read);
  const options = groupMemberPickerOptions(groupId, openingId, read);
  const query = useQuery(options);
  const data = query.isPlaceholderData ? undefined : acceptGroupMemberPickerPage(query, read);

  const openPage = (page: number, q: string) => {
    if (latest.current !== read || !isPageNumber(page)) return;
    const next = { page, q, sequence: read.sequence + 1, ticket: Symbol() };
    latest.current = next;
    setRead(next);
  };
  const currentPage = () => {
    if (latest.current !== read) return undefined;
    const state = client.getQueryState<PickerPage>(options.queryKey);
    return state?.isInvalidated ? undefined : acceptGroupMemberPickerPage(state, read);
  };
  return {
    draft, setDraft, data, currentPage, page: read.page, q: read.q,
    initialPending: read.sequence === 0 && query.isPending,
    error: query.isError ? query.error : null,
    canNext: hasNextGroupMemberPickerPage(data),
    next: () => {
      if (hasNextGroupMemberPickerPage(currentPage())) openPage(read.page + 1, read.q);
    },
    previous: () => openPage(read.page - 1, read.q),
    search: () => openPage(1, draft.trim()),
    clear: () => { setDraft(''); openPage(1, ''); },
  };
}
