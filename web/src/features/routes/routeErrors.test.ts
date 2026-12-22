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
    const body: ApiErrorBody = { code: 'VALIDATION_FAILED', message: 'diagnostic text only', details: params, request_id: 'r1' };
    expect(localizedBodyError(body, translate)).toBe('errors.SIGNED_TUNNEL_UDP_UNAVAILABLE (r1)');
  });

  it('distinguishes port pool exhaustion from a conflicting configured port', () => {
    const body: ApiErrorBody = { code: 'CONFLICT', message: 'server text', request_id: 'r1', details: { requested_ports: '1' } };
    expect(localizedBodyError(body, translate)).toBe('errors.NO_FREE_PORT (r1)');
    expect(localizedBodyError({ ...body, details: { port: '1234' } }, translate)).toBe('errors.CONFLICT (r1)');
  });

  it('explains how to recover a stale edit without implying a port conflict', () => {
    const error = new ApiClientError({ code: 'CONFLICT', status: 409, params: { reason_code: 'stale_route' },
      message: 'revision changed', requestId: 'req-2' });
    expect(localizedError(error, translate)).toBe('errors.STALE_ROUTE (req-2)');
  });

  it.each(['outside_pool', 'port_reserved'])('explains the same listener refusal in the editor and receipts for %s', reason_code => {
    const details = { field: 'listen_port_start', reason_code };
    const error = new ApiClientError({ code: 'VALIDATION_FAILED', message: 'internal', status: 400, params: details, requestId:'sample' });
    const body: ApiErrorBody = { code: 'VALIDATION_FAILED', message: 'internal', details, request_id:'sample' };
    const expected = 'errors.' + reason_code.toUpperCase() + ' (sample)';
    expect(localizedError(error, translate)).toBe(expected);
    expect(localizedBodyError(body, translate)).toBe(expected);
  });

  it.each(['egress_membership', 'egress_group_unsupported', 'egress_private', 'egress_not_fixed', 'egress_direct', 'egress_bound', 'egress_listener_required'])(
    'localizes rejected egress changes for %s without copying backend diagnostics', reason_code => {
      const body: ApiErrorBody = { code: 'VALIDATION_FAILED', message: 'internal details', details: { reason_code }, request_id: 'r1' };
      expect(localizedBodyError(body, translate)).toBe('errors.' + reason_code.toUpperCase() + ' (r1)');
    },
  );

  it('does not replace generic validation or a scope denial', () => {
    const validation = new ApiClientError({
      code: 'VALIDATION_FAILED', message: 'another reason', status: 400, params: { field: 'protocol' },
    });
    const forbidden: ApiErrorBody = { code: 'FORBIDDEN', message: 'not authorized', details: params, request_id: 'r1' };
    expect(localizedError(validation, translate)).toBe('errors.VALIDATION_FAILED');
    expect(localizedBodyError(forbidden, translate)).toBe('errors.FORBIDDEN (r1)');
  });
});
