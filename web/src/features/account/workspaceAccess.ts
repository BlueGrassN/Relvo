import { isApiClientError } from '../../api/client';
import { listGrants, listRoutes } from '../routes/routesApi';
import type { SetupTask } from '../routes/workspace/receipt';

export type WorkspaceRead = 'allowed' | 'denied' | 'expired' | 'unavailable';

// The two resources have independent read permissions. The response is
// projected to a status before it can enter React state or the query cache.
export async function readWorkspaceAccess(
  task: SetupTask, workspaceId: string, signal: AbortSignal,
): Promise<WorkspaceRead> {
  try {
    const page = task === 'grant'
      ? await listGrants(workspaceId, { per_page: 1 }, signal)
      : await listRoutes({ workspace_id: workspaceId, per_page: 1 }, signal);
    if (signal.aborted || page?.page !== 1 || page.per_page !== 1 || !Number.isSafeInteger(page.total)
      || page.total < 0 || !Array.isArray(page.items) || page.items.length !== Math.min(page.total, 1)) {
      return 'unavailable';
    }
    // A newly registered workspace usually has a valid, empty first page.
    return page.items.every(item => item?.workspace_id === workspaceId && typeof item.id === 'string' && item.id.trim())
      ? 'allowed' : 'unavailable';
  } catch (error) {
    if (isApiClientError(error)) {
      if (error.status === 401 || error.code === 'UNAUTHORIZED') return 'expired';
      if (error.status === 403 || error.code === 'FORBIDDEN') return 'denied';
    }
    return 'unavailable';
  }
}
