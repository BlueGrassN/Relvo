import { listGroups, listMembers } from '../nodes/api';
import { isIngress } from '../routes/IngressChoice';
import type { NodeRow } from './dashboardApi';

// The group list doesn't carry membership. Limit this optional setup hint
// to four detail reads, and make no negative assertion about other groups.
const DETAIL_LIMIT = 4;

export async function findOnlineIngress(nodes: readonly NodeRow[]) {
  const online = new Set(nodes.filter(node => node.status === 'online').map(node => node.id));
  if (!online.size) return null;
  const groups = await listGroups({ page: 1, per_page: 200 });
  const candidates = groups.items.filter(isIngress).slice(0, DETAIL_LIMIT);
  const results = await Promise.all(candidates.map(async ({ id }) => {
    const members = await listMembers(id);
    return members.some(member => member.group_id === id && online.has(member.node_id)) ? id : null;
  }));
  return results.find(Boolean) ?? null;
}
