import type { NodeResponse } from './dto';
import { tunnelParts } from './builders';
import { managedEndpoint } from './managed';

type EnrollmentNode = Pick<NodeResponse, 'id' | 'origin' | 'peer_grant_id' | 'ed25519_pubkey' | 'tunnel_endpoint'>;

// Compare the published host as well as the listener port. Even a change
// within one address family revokes the previous enrollment on the server.
export function enrollIdentity(node: EnrollmentNode) {
  const value = node.tunnel_endpoint;
  const mode = value && typeof value === 'object' && !Array.isArray(value) && typeof value.mode === 'string'
    ? value.mode : value == null ? 'direct' : 'manual';
  const { addr, port } = tunnelParts(value);
  return JSON.stringify([node.id, node.origin, node.peer_grant_id, node.ed25519_pubkey, mode, addr, port, Boolean(managedEndpoint(value))]);
}
