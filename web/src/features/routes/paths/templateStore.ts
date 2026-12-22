import { apiClient, isApiClientError, unwrapApiData } from '../../../api/client';
import type { components } from '../../../api/generated';
import { isUuid, NIL_UUID } from '../routeForm';
import { parsePaths, catalogScope } from './catalog';
import type { NamedPath } from './inventory';
import { samePath } from './selection';

type Document = components['schemas']['TunnelTemplateCatalog'];
const endpoint = '/api/v1/workspaces/{workspace_id}/tunnel-templates';

export function catalogIdentity(scope: string) {
  const [user, workspace] = scope.split('.');
  if (catalogScope(user, workspace) !== scope) throw new Error('Missing template scope');
  return { user, workspace };
}

function checked(scope: string, value: Document, maxHops?: number): Document {
  const { user, workspace } = catalogIdentity(scope);
  if (!value || value.user_id !== user || value.workspace_id !== workspace
    || typeof value.revision !== 'string' || !isUuid(value.revision) || value.revision !== value.revision.trim()) {
    throw new Error('Invalid template scope or revision');
  }
  const paths = parsePaths(value.paths, maxHops);
  if (value.revision === NIL_UUID && paths.length) throw new Error('Invalid template list');
  return { workspace_id: workspace, user_id: user, revision: value.revision, paths };
}

export async function loadTemplates(scope: string, signal: AbortSignal, maxHops?: number): Promise<Document> {
  const { workspace, user } = catalogIdentity(scope);
  const result = await unwrapApiData<Document>(apiClient.GET(endpoint, {
    signal, params: { path: { workspace_id: workspace }, query: { expected_user_id: user } },
  }));
  return checked(scope, result, maxHops);
}

export async function saveTemplates(scope: string, revision: string, paths: NamedPath[], maxHops?: number) {
  const { workspace, user } = catalogIdentity(scope);
  // Allowlist before sending any byte. Never serialize a route or an API node.
  const clean = parsePaths(paths, maxHops);
  const result = checked(scope, await unwrapApiData<Document>(apiClient.PUT(endpoint, {
    params: { path: { workspace_id: workspace } },
    body: { expected_user_id: user, revision, paths: clean },
  })), maxHops);
  if (result.revision === revision || result.revision === NIL_UUID
    || result.paths.length !== clean.length
    || result.paths.some((path, index) => !samePath(path, clean[index]))) {
    throw new Error('Unconfirmed template update');
  }
  return result;
}

export function catalogError(error: unknown) {
  if (isApiClientError(error)) {
    if (error.status === 409) return 'errors.concurrent';
    if (error.status === 401 || error.status === 403) return 'errors.denied';
    if (error.status === 400 || error.status === 422) return 'errors.rejected';
  }
  return 'errors.sync';
}
