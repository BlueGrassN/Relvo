import { z } from 'zod';
import type { components } from '../../api/generated';
import { getWithQuery } from '../../api/request';

export type GroupPorts = components['schemas']['NodeGroupPortsResponse'];
export type Protocol = GroupPorts['protocol'];
export const protocols = ['tcp', 'udp', 'tcp_udp'] as const;
const port = z.int().min(1).max(65535);
const intervals = z.array(z.object({ start: port, end: port })).refine(ranges =>
  ranges.every(({ start, end }, i) => start <= end && (i === 0 || ranges[i - 1].end < start)));
const count = z.int().nonnegative();
const inventory = z.object({
  group_id: z.string(), protocol: z.enum(protocols), listen_ip: z.string().min(1),
  members: count, maintenance: count, offline: count,
  pool: intervals, reserved: intervals, occupied: intervals, available: intervals, automatic: intervals,
}).refine(data => data.offline + data.maintenance <= data.members);

export async function readGroupPorts(
  groupId: string, protocol: Protocol, listenIp: string, signal: AbortSignal,
): Promise<GroupPorts> {
  const path = '/api/v1/node-groups/' + encodeURIComponent(groupId) + '/ports';
  const data = inventory.parse(await getWithQuery(path, { protocol, listen_ip: listenIp }, signal));
  if (data.group_id !== groupId || data.protocol !== protocol) throw new Error('Unexpected port inventory');
  return data;
}

export function countPorts(ranges: GroupPorts['pool']) {
  return ranges.reduce((sum, { start, end }) => sum + end - start + 1, 0);
}

/** The server resolves availability. Restrictions may overlap, so they cannot be subtracted as counts. */
export function lookupPort(data: GroupPorts, input: string) {
  const value = Number(input);
  if (!/^\d{1,5}$/.test(input) || !port.safeParse(value).success) return 'invalid';
  const has = (ranges: GroupPorts['pool']) => ranges.some(({ start, end }) => start <= value && value <= end);
  if (!has(data.pool)) return 'outside';
  if (has(data.reserved)) return has(data.occupied) ? 'both' : 'reserved';
  if (has(data.occupied)) return 'occupied';
  if (!has(data.available)) return 'unavailable';
  return has(data.automatic) ? 'automatic' : 'manual';
}
