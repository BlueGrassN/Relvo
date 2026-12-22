import type { components } from '../../api/generated';

export type ProxyProtoMode = components['schemas']['ProxyProtoMode'];
export type OutboundProxyProto = components['schemas']['OutboundProxyProto'];

export const OUTBOUND_PP: readonly OutboundProxyProto[] = ['off', 'v1', 'v2'];
export const INBOUND_PP: readonly ProxyProtoMode[] = [...OUTBOUND_PP, 'auto'];
