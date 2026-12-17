import { beforeEach, describe, expect, it, vi } from 'vitest';
import { findOnlineIngress } from './ingress';

const read = vi.hoisted(() => ({ listGroups: vi.fn(), listMembers: vi.fn() }));
vi.mock('../nodes/api', () => read);

const nodes = ['online', 'offline'].map(status => ({
  id: status + '-id', name: status, status, billing_reset_day: 1, billing_timezone: 'UTC',
  node_billing_direction: 'nic_tx_only', over_limit_action: 'alert',
}));

beforeEach(() => {
  vi.resetAllMocks();
  read.listGroups.mockResolvedValue({ items: [
    { id: 'out', role: 'egress' }, { id: 'in', role: 'ingress' }, { id: 'mixed', role: 'hybrid' },
  ] });
});

describe('overview setup', () => {
  it('only advances for an online member of the ingress or hybrid group being inspected', async () => {
    read.listMembers.mockImplementation(async group => group === 'in'
      ? [{ group_id: 'in', node_id: 'offline-id' }, { group_id: 'out', node_id: 'online-id' }]
      : [{ group_id: group, node_id: 'online-id' }]);
    expect(await findOnlineIngress(nodes)).toBe('mixed');
    expect(read.listMembers.mock.calls).toEqual([['in'], ['mixed']]);
  });

  it('skips the group read if no member can be online', async () => {
    expect(await findOnlineIngress(nodes.slice(1))).toBeNull();
    expect(read.listGroups).not.toHaveBeenCalled();
  });

  it('limits membership fan-out and never infers an assignment from group presence', async () => {
    read.listGroups.mockResolvedValue({ items: Array.from({ length: 200 }, (_, id) => ({ id: String(id), role: 'ingress' })) });
    read.listMembers.mockResolvedValue([]);
    expect(await findOnlineIngress(nodes)).toBeNull();
    expect(read.listMembers).toHaveBeenCalledTimes(4);
  });

  it('preserves membership read failures instead of advancing the wizard', async () => {
    read.listMembers.mockRejectedValue(new Error('Could not verify membership'));
    await expect(findOnlineIngress(nodes)).rejects.toThrow('Could not verify membership');
  });
});
