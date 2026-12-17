import { describe, expect, it, vi } from 'vitest';

const bootStub = vi.hoisted(() => ({ getBootConfig: () => ({ secretBasePath: '', apiBasePath: '/api/v1' }) }));
// @ts-expect-error -- Vitest's virtual module option is available at runtime.
vi.mock('@/lib/boot', () => bootStub, { virtual: true });

import { ApiClientError, type ApiErrorBody } from '../../api/client';
import { localizedBodyError, localizedError } from './routeErrors';

const translate = (key: string): string => key;
const params = { field: 'protocol', reason_code: 'signed_tunnel_udp_unavailable' };

describe('managed tunnel protocol validation copy', () => {
  it('shows the specific reason in the route form and preserves its request id', () => {
    const error = new ApiClientError({
      code: 'VALIDATION_FAILED', message: 'diagnostic text only', status: 400, params, requestId: 'req-1',
    });
    expect(localizedError(error, translate)).toBe('errors.SIGNED_TUNNEL_UDP_UNAVAILABLE (req-1)');
  });

  it('shows the same reason for an unsupported batch item', () => {
    const body: ApiErrorBody = { code: 'VALIDATION_FAILED', message: 'diagnostic text only', params };
    expect(localizedBodyError(body, translate)).toBe('errors.SIGNED_TUNNEL_UDP_UNAVAILABLE');
  });

  it('distinguishes port pool exhaustion from a conflicting configured port', () => {
    const body: ApiErrorBody = { code: 'CONFLICT', message: 'server text', params: { requested_ports: '1' } };
    expect(localizedBodyError(body, translate)).toBe('errors.NO_FREE_PORT');
    expect(localizedBodyError({ ...body, params: { port: '1234' } }, translate)).toBe('errors.CONFLICT');
  });

  it('explains how to recover a stale edit without implying a port conflict', () => {
    const error = new ApiClientError({ code: 'CONFLICT', status: 409, params: { reason_code: 'stale_route' },
      message: 'revision changed', requestId: 'req-2' });
    expect(localizedError(error, translate)).toBe('errors.STALE_ROUTE (req-2)');
  });

  it('does not replace generic validation or a scope denial', () => {
    const validation = new ApiClientError({
      code: 'VALIDATION_FAILED', message: 'another reason', status: 400, params: { field: 'protocol' },
    });
    const forbidden: ApiErrorBody = { code: 'FORBIDDEN', message: 'not authorized', params };
    expect(localizedError(validation, translate)).toBe('errors.VALIDATION_FAILED');
    expect(localizedBodyError(forbidden, translate)).toBe('errors.FORBIDDEN');
  });
});
