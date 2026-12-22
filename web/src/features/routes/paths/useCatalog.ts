import { useEffect } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { loadTemplates, saveTemplates, catalogError } from './templateStore';
import type { NamedPath } from './inventory';

const queryKey = (scope: string | null) => ['tunnel-templates', scope] as const;
type Document = Awaited<ReturnType<typeof loadTemplates>>;
type Data = { paths: NamedPath[]; revision?: string; issue: string | null };

function view(data: Document | undefined, error: unknown): Data {
  if (error || !data) return { paths: [], issue: error ? catalogError(error) : 'loading' };
  return { paths: data.paths, issue: null, revision: data.revision };
}

const channelName = 'relvo.templates.changed';
function channel() {
  try {
    return typeof BroadcastChannel === 'function' ? new BroadcastChannel(channelName) : undefined;
  } catch {
    // Browser policies can disable channels. Revision checks still run on every save.
    return undefined;
  }
}

export function useCatalog(scope: string | null, maxHops?: number) {
  const client = useQueryClient();
  const key = [...queryKey(scope), maxHops] as const;
  const query = useQuery({
    queryKey: key, queryFn: ({ signal }) => {
      if (!scope) throw new Error('Missing template scope');
      return loadTemplates(scope, signal, maxHops);
    },
    enabled: !!scope, retry: false, gcTime: 0, staleTime: 2000, refetchOnWindowFocus: 'always',
  });
  useEffect(() => {
    if (!scope) return;
    const events = channel();
    if (!events) return;
    events.onmessage = event => {
      if (event.data === scope) void client.invalidateQueries({ queryKey: queryKey(scope) });
    };
    return () => events.close();
  }, [client, scope]);
  const current: Data = scope ? view(query.data, query.error) : { paths: [], issue: 'errors.scope' };
  async function reload() {
    const result = await query.refetch();
    return view(result.data, result.error);
  }
  async function save(snapshot: Data, paths: NamedPath[]): Promise<string | null> {
    if (!scope) return 'errors.scope';
    if (query.isError) return catalogError(query.error);
    if (paths.length > 100) return 'errors.capacity';
    if (snapshot.revision !== current.revision) return 'errors.concurrent';
    if (!snapshot.revision) return 'errors.sync';
    try {
      const saved = await saveTemplates(scope, snapshot.revision, paths, maxHops);
      await client.cancelQueries({ queryKey: key });
      if (client.getQueryState(key)) client.setQueryData(key, saved);
      const events = channel();
      events?.postMessage(scope);
      events?.close();
      return null;
    } catch (error) {
      return catalogError(error);
    }
  }
  return { current, reload, save };
}

export type Catalog = ReturnType<typeof useCatalog>;
