import { describe, expect, it } from 'vitest';
import {
  buildGroupUpdate,
  buildNodeCreate,
  buildNodeUpdate,
  isSingleObjectTunnel,
  summarizeTunnelEndpoint,
  tunnelParts,
} from './builders';
import type { JsonValue } from './dto';
import { groupFormSchema, nodeFormSchema, type GroupFormValues, type NodeFormValues } from './schemas';

const nodeValues: NodeFormValues = {
  name: 'edge-1',
  listenIps: '203.0.113.10',
  publicAddrs: 'edge.example.com',
  tunnelAddr: '10.0.0.5',
  tunnelPort: '8443',
  natPortMap: '',
  portPoolSpec: '20000-29999',
  reservedPorts: '',
  ed25519Pubkey: 'pk',
  monthlyLimit: '1000000',
  billingResetDay: '1',
  billingTimezone: 'UTC',
  nodeBillingDirection: 'nic_tx_only',
  overLimitAction: 'alert',
  provider: 'acme',
  expiresAt: '',
  maxOfflineSecs: '',
};

const groupValues: GroupFormValues = {
  name: 'g1',
  role: 'ingress',
  publicAddrs: '',
  billingDirection: 'both_sum',
  multiplierMode: 'ingress_only',
  multiplierBps: '10000',
  overheadBps: '10000',
  allowPrivateTargets: false,
};

it('allows a zero group rate without confirming it in the serializer, and keeps positive overhead', () => {
  const schema = groupFormSchema(key => key);
  const free = { ...groupValues, multiplierBps: '0' };
  expect(schema.safeParse(free).success).toBe(true);
  expect(buildGroupUpdate(free).multiplier_bps).toBe(0);
  expect(buildGroupUpdate(free).confirm_free_rate).toBeUndefined();
  expect(schema.safeParse({ ...free, overheadBps: '0' }).success).toBe(false);
  expect(schema.safeParse({ ...free, multiplierBps: '-1' }).success).toBe(false);
});

describe('tunnel preservation on update (F1)', () => {
  it('never derives a base address from an alias, array, or alternate address encoding', () => {
    const invalid: JsonValue[] = [null, 'edge.example:443', [{ addr: 'edge.example', port: 443 }],
      { addr: 'edge.example', port: '443' }, { addr: 'edge.example' }, { ip: '10.0.0.5', port: 443 },
      { host: 'edge.example', port: 443 }, { hostname: 'edge.example', port: 443 }];
    for (const value of invalid) {
      expect(summarizeTunnelEndpoint(value)).toBe('—');
      expect(tunnelParts(value)).toEqual({ addr: '', port: '' });
      expect(buildNodeUpdate(nodeValues, value)).not.toHaveProperty('tunnel_endpoint');
    }
    expect(summarizeTunnelEndpoint({ addr: 'fd01::1', port: 8443 })).toBe('[fd01::1]:8443');
  });

  it('exact single-object shape: unchanged omitted, changed included', () => {
    const stored = { addr: '10.0.0.5', port: 8443 };
    expect('tunnel_endpoint' in buildNodeUpdate(nodeValues, stored)).toBe(false);
    const changed = buildNodeUpdate({ ...nodeValues, tunnelPort: '9443' }, stored);
    expect(changed.tunnel_endpoint).toEqual({ addr: '10.0.0.5', port: 9443 });
  });

  it('create always sends the tunnel object', () => {
    expect(buildNodeCreate(nodeValues).tunnel_endpoint).toEqual({ addr: '10.0.0.5', port: 8443 });
  });

  it('classifies only the exact {addr,port} shape as editable', () => {
    expect(isSingleObjectTunnel({ addr: 'h', port: 1 })).toBe(true);
    expect(isSingleObjectTunnel({ host: 'h', port: 1 })).toBe(false);
    expect(isSingleObjectTunnel([{ addr: 'h', port: 1 }])).toBe(false);
    expect(isSingleObjectTunnel('h')).toBe(false);
    expect(isSingleObjectTunnel(null)).toBe(false);
    expect(isSingleObjectTunnel({ addr: 'h', port: 0 })).toBe(false);
  });
});

describe('explicit clears on update (F3)', () => {
  it('blank optional fields are omitted on creation and cleared on edit', () => {
    const values = { ...nodeValues, provider: '', monthlyLimit: '', expiresAt: '', maxOfflineSecs: '', natPortMap: '' };
    const body = buildNodeUpdate(values, { addr: '10.0.0.5', port: 8443 });
    for (const field of ['provider', 'nat_port_map', 'expires_at', 'monthly_traffic_limit_bytes', 'max_offline_secs']) {
      expect(body).toHaveProperty(field, null);
      expect(buildNodeCreate(values)).not.toHaveProperty(field);
    }
    expect(buildNodeUpdate({ ...values, monthlyLimit: '0' }, null).monthly_traffic_limit_bytes).toBe(0);
  });

  it('group GeoDNS clear sends explicit [] on update', () => {
    expect(buildGroupUpdate(groupValues).public_addrs).toEqual([]);
    expect(buildGroupUpdate({ ...groupValues, publicAddrs: 'a.example.com' }).public_addrs).toEqual([
      'a.example.com',
    ]);
  });
});

describe('first node setup', () => {
  const create = nodeFormSchema(key => key, { mode: 'create', tunnelEditable: true });
  const blank = { ...nodeValues, tunnelAddr: '', tunnelPort: '' };
  it('permits direct forwarding without a tunnel and rejects partial endpoints', () => {
    expect(create.safeParse(blank).success).toBe(true);
    expect(buildNodeCreate(blank).tunnel_endpoint).toBeNull();
    expect(create.safeParse({ ...blank, tunnelPort: '443' }).success).toBe(false);
    expect(create.safeParse({ ...blank, tunnelAddr: 'edge.example.com' }).success).toBe(false);
  });
  it('accepts only an explicit manual host with a valid integer port', () => {
    const manual = { ...nodeValues, connectionMode: 'manual' as const };
    expect(create.safeParse(manual).success).toBe(true);
    for (const tunnelAddr of ['host.example:443', 'https://edge.example', '127.0.0.1:443', '[2001:db8::1]']) {
      expect(create.safeParse({ ...manual, tunnelAddr }).success).toBe(false);
    }
    for (const tunnelPort of ['25', '-1', '0', '65536', '80.5']) {
      expect(create.safeParse({ ...manual, tunnelPort }).success).toBe(false);
    }
  });

  it('adds a first endpoint explicitly without erasing an existing endpoint', () => {
    const edit = nodeFormSchema(key => key, { mode: 'edit', tunnelEditable: true, hasTunnel: true });
    expect(edit.safeParse(blank).success).toBe(false);
    expect(buildNodeUpdate(blank, null, true)).not.toHaveProperty('tunnel_endpoint');
    expect(buildNodeUpdate(nodeValues, null, true).tunnel_endpoint).toEqual({ addr: '10.0.0.5', port: 8443 });
  });
  it('reports invalid NAT JSON at its field without throwing', () => {
    const result = create.safeParse({ ...blank, natPortMap: '{' });
    expect(result.error?.issues).toContainEqual(expect.objectContaining({
      path: ['natPortMap'], message: 'validation.natJsonInvalid',
    }));
  });
});

describe('managed TLS setup', () => {
  const create = nodeFormSchema(key => key, { mode: 'create', tunnelEditable: true });
  const fields = { ...nodeValues, connectionMode: 'managed' as const, publicAddrs: '', listenIps: '',
    tunnelAddr: '10.1.1.1', tunnelPort: '1234', ed25519Pubkey: '', portPoolSpec: '' };
  const stored = { mode: 'auto_tls', addr: fields.tunnelAddr, port: 23232 };
  it('does not expose IX links, guess a port or require a manual key', () => {
    expect(create.safeParse(fields).success).toBe(true);
    expect(buildNodeCreate(fields)).toMatchObject({
      tunnel_endpoint: { mode: 'auto_tls', addr: fields.tunnelAddr },
      listen_ips: [], public_addrs: [], ed25519_pubkey: '', port_pool_spec: '',
    });
    expect(buildNodeCreate(fields).tunnel_endpoint).not.toHaveProperty('port');
    expect(buildNodeCreate({ ...fields, connectionMode: 'direct' }).tunnel_endpoint).toBeNull();
  });
  it('preserves an existing port and only submits an explicit change', () => {
    expect(buildNodeUpdate(fields, stored)).not.toHaveProperty('tunnel_endpoint');
    expect(buildNodeUpdate(fields, { ...stored, extra: true })).not.toHaveProperty('tunnel_endpoint');
    expect(buildNodeUpdate({ ...fields, tunnelAddr: 'fd01::2' }, stored).tunnel_endpoint)
      .toEqual({ mode: 'auto_tls', addr: 'fd01::2' });
    expect(buildNodeUpdate(fields, null, true).tunnel_endpoint).toEqual({ mode: 'auto_tls', addr: '10.1.1.1' });
    expect(buildNodeUpdate({ ...fields, connectionMode: 'manual' }, stored)).not.toHaveProperty('tunnel_endpoint');
  });
  it.each(['', 'host.example:1234', 'https://edge.example', '[fd00::1]', '10.0.0.0/24', 'localhost'])('rejects %s as an inter-node address', tunnelAddr => {
    expect(create.safeParse({ ...fields, tunnelAddr }).error?.issues[0].path).toEqual(['tunnelAddr']);
  });
  it('rejects active NAT translation in managed mode', () => {
    expect(create.safeParse({ ...fields, natPortMap: '{"1234": 1235}' }).error?.issues[0].path).toEqual(['natPortMap']);
  });
});

describe('explicit registered listeners', () => {
  const transports = [{ scheme: 'stream', label: 'Private stream', carrier: 'TCP' as const }];
  const base = { addr: nodeValues.tunnelAddr, port: 8443 };
  const values: NodeFormValues = { ...nodeValues, connectionMode: 'manual', listenerPorts: { stream: '9040' } };
  const stored = { ...base, tunnel_listens: [{ scheme: 'stream', addr: base.addr, port: 9040 }] };
  it('adds a named socket without changing the default, and preserves unfamiliar registrations', () => {
    expect(buildNodeCreate(values).tunnel_endpoint).toEqual(stored);
    expect(buildNodeUpdate(values, base, false, transports).tunnel_endpoint).toEqual(stored);
    expect(buildNodeUpdate(values, stored, false, transports)).not.toHaveProperty('tunnel_endpoint');
    const clear = { ...values, listenerPorts: { stream: '' } };
    expect(buildNodeUpdate(clear, stored, false, transports).tunnel_endpoint).toEqual(base);
    expect(buildNodeUpdate(clear, stored)).not.toHaveProperty('tunnel_endpoint');
    expect(buildNodeUpdate(clear, { ...stored, note: 'preserve' }, false, transports)).not.toHaveProperty('tunnel_endpoint');
    expect(buildNodeCreate({ ...values, connectionMode: 'managed' }).tunnel_endpoint).toEqual({ mode: 'auto_tls', addr: base.addr });
  });
  it('rejects unknown, invalid and conflicting ports', () => {
    const schema = nodeFormSchema(k => k, { mode: 'create', tunnelEditable: true, transports });
    expect(schema.safeParse(values).success).toBe(true);
    for (const listenerPorts of [{ stream: '25' }, { stream: '0' }, { stream: '65536' }, { stream: '8443' }, { other: '4040' }]) {
      expect(schema.safeParse({ ...values, listenerPorts }).success).toBe(false);
    }
  });
});
