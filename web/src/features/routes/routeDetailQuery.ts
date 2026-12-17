import { queryOptions } from '@tanstack/react-query';
import { getRoute } from './routesApi';

/** A mounted drawer observes this route only. List and SSE invalidation share
 * the 'routes' prefix; status polling has its own key and cannot refresh it. */
export function routeDetailQueryOptions(id: string) {
  return queryOptions({
    queryKey: ['routes', id, 'detail'] as const,
    queryFn: () => getRoute(id),
    retry: false,
  });
}
