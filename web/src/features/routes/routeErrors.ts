import { isApiClientError, type ApiErrorBody, type ClientErrorCode } from '../../api/client';

/**
 * Map a typed API error (or a per-item `ApiErrorBody` from batch
 * create) to a localized `routes.errors.*` key. The server's English
 * `message` is never primary copy; unknown codes fall back to the
 * generic copy while preserving code + request_id for support.
 */
const KNOWN: ReadonlySet<string> = new Set([
  'UNAUTHORIZED', 'FORBIDDEN', 'NOT_FOUND', 'BAD_REQUEST', 'CONFLICT',
  'RATE_LIMITED', 'LOOP_DETECTED', 'QUOTA_EXCEEDED', 'SSRF_BLOCKED',
  'VALIDATION_FAILED', 'INTERNAL_ERROR',
  'NETWORK_ERROR', 'UNKNOWN_ERROR',
]);

export function errorKeyForCode(code: string | undefined): string {
  return code && KNOWN.has(code) ? `errors.${code}` : 'errors.UNKNOWN_ERROR';
}

function errorKeyForDetails(code: ClientErrorCode, params?: Readonly<Record<string, string>>): string {
  if (code === 'CONFLICT' && params?.reason_code === 'stale_route') return 'errors.STALE_ROUTE';
  if (code === 'CONFLICT' && params?.requested_ports) return 'errors.NO_FREE_PORT';
  if (code === 'VALIDATION_FAILED' && params?.reason_code === 'signed_tunnel_udp_unavailable') {
    return 'errors.SIGNED_TUNNEL_UDP_UNAVAILABLE';
  }
  if (code === 'VALIDATION_FAILED') {
    switch (params?.reason_code) {
      case 'outside_pool': return 'errors.OUTSIDE_POOL';
      case 'port_reserved': return 'errors.PORT_RESERVED';
      case 'egress_not_fixed': return 'errors.EGRESS_NOT_FIXED';
      case 'egress_membership': return 'errors.EGRESS_MEMBERSHIP';
      case 'egress_group_unsupported': return 'errors.EGRESS_GROUP_UNSUPPORTED';
      case 'egress_private': return 'errors.EGRESS_PRIVATE';
      case 'egress_direct': return 'errors.EGRESS_DIRECT';
      case 'egress_listener_required': return 'errors.EGRESS_LISTENER_REQUIRED';
      case 'egress_bound': return 'errors.EGRESS_BOUND';
    }
  }
  return errorKeyForCode(code);
}

export function localizedError(error: unknown, t: (key: string, opts: Record<string, unknown>) => string): string {
  if (isApiClientError(error)) {
    const base = t(errorKeyForDetails(error.code, error.params), {});
    return error.requestId ? `${base} (${error.requestId})` : base;
  }
  return t('errors.UNKNOWN_ERROR', {});
}

export function localizedBodyError(body: ApiErrorBody, t: (key: string, opts: Record<string, unknown>) => string): string {
  const code: ClientErrorCode = body.code;
  const label = t(errorKeyForDetails(code, body.details), body.details?.field ? { field: body.details.field } : {});
  return body.request_id ? `${label} (${body.request_id})` : label;
}
