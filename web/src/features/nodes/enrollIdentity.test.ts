import { describe, expect, it } from 'vitest';
import { enrollIdentity } from './enrollIdentity';

const endpoint = { mode: 'auto_tls', addr: '10.1.2.3', port: 23100 };
const node = { id: 'node-1', origin: 'local' as const, ed25519_pubkey: '', tunnel_endpoint: endpoint };

describe('command scope', () => {
  it('uses stable listener and identity data only', () => {
    const refreshed = { ...node, config_version: 15, status: 'offline', name: 'Edited',
      tunnel_endpoint: { port: 23100, addr: '10.1.2.3', mode: 'auto_tls' } };
    expect(enrollIdentity(refreshed)).toBe(enrollIdentity(node));
  });

  it.each([
    { id: 'node-2' }, { ed25519_pubkey: 'a'.repeat(64) }, { peer_grant_id: 'other' },
    { tunnel_endpoint: null }, { tunnel_endpoint: { addr: endpoint.addr, port: endpoint.port } },
    { tunnel_endpoint: { ...endpoint, addr: 'fd12:3456::8' } },
    { tunnel_endpoint: { ...endpoint, addr: '10.1.2.4' } },
    { tunnel_endpoint: { ...endpoint, port: 23101 } },
  ])('retires receipts on %j', patch => {
    expect(enrollIdentity({ ...node, ...patch })).not.toEqual(enrollIdentity(node));
  });
});
