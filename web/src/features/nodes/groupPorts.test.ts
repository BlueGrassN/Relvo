import { expect, it, vi } from 'vitest';
import { getWithQuery } from '../../api/request';
import { countPorts, lookupPort, readGroupPorts, type GroupPorts } from './groupPorts';

vi.mock('../../api/request', () => ({ getWithQuery: vi.fn() }));
const range = (start: number, end = start) => ({ start, end });
const inventory: GroupPorts = {
  group_id: 'group', protocol: 'tcp_udp', listen_ip: '::1', members: 3, maintenance: 1, offline: 1,
  pool: [range(1, 1026), range(65535)], reserved: [range(1022, 1023)], occupied: [range(1023, 1024)],
  available: [range(1, 1021), range(1025, 1026), range(65535)],
  automatic: [range(1025, 1026), range(65535)],
};

it('counts inclusive endpoints and renders the server sets, even if exclusions overlap', () => {
  expect(countPorts(inventory.pool)).toBe(1027);
  expect(countPorts(inventory.available)).toBe(1024);
  expect(countPorts(inventory.automatic)).toBe(3);
  expect(countPorts([])).toBe(0);
  for (const [port, result] of Object.entries({
    0: 'invalid', 1: 'manual', 1021: 'manual', 1022: 'reserved', 1023: 'both', 1024: 'occupied',
    1025: 'automatic', 1026: 'automatic', 1027: 'outside', 65535: 'automatic', 65536: 'invalid',
    '-1': 'invalid', '1e3': 'invalid', '2.3': 'invalid',
  })) expect(lookupPort(inventory, port)).toEqual(result);
  expect(lookupPort({ ...inventory, automatic: [] }, '1026')).toBe('manual');
});

it('queries one group with the selected protocol and address only', async () => {
  const signal = new AbortController().signal;
  vi.mocked(getWithQuery).mockResolvedValueOnce(inventory);
  await expect(readGroupPorts('group', 'tcp_udp', '::1', signal)).resolves.toEqual(inventory);
  expect(getWithQuery).toHaveBeenCalledWith('/api/v1/node-groups/group/ports', {
    protocol: 'tcp_udp', listen_ip: '::1',
  }, signal);
});

it('rejects a mismatched group or protocol, impossible member counts and malformed intervals', async () => {
  for (const change of [
    { group_id: 'elsewhere' }, { protocol: 'tcp' }, { maintenance: 3 }, { occupied: null },
    { available: [range(1, 3), range(3, 7)] }, { pool: [range(0)] },
    { reserved: [range(20, 10)] }, { automatic: [range(65536)] },
  ]) {
    vi.mocked(getWithQuery).mockResolvedValueOnce({ ...inventory, ...change });
    await expect(readGroupPorts('group', 'tcp_udp', '::1', new AbortController().signal)).rejects.toThrow();
  }
});
