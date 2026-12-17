import { apiClient, unwrapApiData, unwrapApiResponse } from './client';

/** Shared pagination types from dto/envelope.rs. */
export interface PageQuery {
  page?: number;
  per_page?: number;
  q?: string;
  sort?: string;
}

export interface PageResponse<T> {
  items: T[];
  total: number;
  page: number;
  per_page: number;
}

type RequestArgs =
  | [method: 'GET', path: string, options?: { params: { query: object }; signal?: AbortSignal }]
  | [method: 'POST', path: string, options?: { body: unknown }]
  | [method: 'PUT' | 'PATCH', path: string, options: { body: unknown }]
  | [method: 'DELETE', path: string, options?: undefined];

// The generated operations omit these request and response bodies. Confine
// the cast here and keep each feature's typed DTOs at its public boundary.
function send(...[method, ...args]: RequestArgs) {
  type Call = (...params: typeof args) => Parameters<typeof unwrapApiData>[0];
  const client = apiClient as unknown as Record<typeof method, Call>;
  return client[method]?.(...args) ?? Promise.reject(new Error(`unsupported ${method}`));
}

export function apiRequest<T = unknown>(...args: RequestArgs): Promise<T> {
  return unwrapApiData<T>(send(...args));
}

/** For writes whose confirmation requires a specific HTTP status and envelope. */
export async function postWithStatus<T>(path: string, body: unknown) {
  const raw = await unwrapApiResponse<T>(send('POST', path, { body }).then(result => {
    if (result.response.ok && (!result.data || typeof result.data !== 'object' || !('data' in result.data))) {
      throw new Error('Missing response envelope');
    }
    return result;
  }));
  return raw;
}

/** Some deletions require explicit confirmation by HTTP status. */
export function deleteWithStatus(path: string) {
  return unwrapApiResponse(send('DELETE', path));
}

/** Only for endpoints where an empty filter means to omit that parameter. */
export function getWithQuery<T>(path: string, filters: object, signal?: AbortSignal): Promise<T> {
  const query = Object.fromEntries(Object.entries(filters).filter(([, v]) => v !== undefined && v !== ''));
  return apiRequest('GET', path, { params: { query }, ...(signal ? { signal } : {}) });
}
