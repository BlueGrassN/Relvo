// One workspace, three node roles. All addresses and pasted data are synthetic.
const uuid = (n) => 'a330d100-1d70-418f-96a0-' + String(n).padStart(12, '0');
const tenant = uuid(1);
export const [entry, relay, exit, alternate] = [
  ['上海入口', 'sh'], ['首尔中继', 'sel'], ['东京出口', 'tyo'], ['大阪出口', 'osa'],
].map(([name, city], i) => ({
  id: uuid(10 + i), name, status: 'online', origin: 'local', config_version: 1, billing_timezone: 'UTC',
  ed25519_pubkey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  public_addrs: [city + '.example.com'], tunnel_endpoint: { addr: city + '.example.com', port: 8443 },
}));
const nodes = [entry, relay, exit, alternate];
const groups = ['ingress', 'relay', 'egress'].map((role, i) => ({
  id: uuid(20 + i), name: ['华东入口组', '中继组', '日本出口组'][i], role,
  multiplier_mode: 'ingress_only', multiplier_bps: 10000, overhead_factor_bps: 10000,
  billing_direction: 'both', public_addrs: i === 0 ? ['edge.example.com'] : [],
}));
export const ingress = groups[0];
const members = nodes.map((node, i) => ({ group_id: groups[Math.min(i, 2)].id, node_id: node.id }));

export function fixture() {
  const requests = [], creates = [], routes = [], updates = [], batches = [];
  const templates = {
    user_id: uuid(2), workspace_id: tenant, paths: [],
    revision: '00000000-0000-0000-0000-000000000000',
  };
  let revision = 900;
  function changeTemplates(paths) {
    templates.paths = structuredClone(paths);
    templates.revision = uuid(++revision);
  }
  function create(body) {
    const port = 20001 + routes.length;
    const route = { ...body, id: uuid(port), traffic_used_bytes: 0, lifecycle_state: 'active',
      listen_port_start: port, listen_port_end: port, matcher_value: String(port) };
    routes.push(route);
    return route;
  }

  function api(path, query, method, body) {
    requests.push([path, query.toString(), body]);
    const page = (items) => ({ data: { items, page: 1, per_page: Number(query.get('per_page') ?? 20), total: items.length } });
    if (path.endsWith('/auth/me')) return { data: { user_id: uuid(2), tenant_id: tenant, role: 'super_admin',
      auth_method: 'cookie-session', scopes: ['system.admin'] } };
    if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
    if (path.endsWith('/workspaces/' + tenant + '/tunnel-templates')) {
      if (method === 'GET' && query.get('expected_user_id') === templates.user_id) return { data: templates };
      if (method === 'PUT') {
        const update = JSON.parse(body);
        if (update.expected_user_id !== templates.user_id || update.revision !== templates.revision) return;
        changeTemplates(update.paths);
        return { data: templates };
      }
    }
    if (path.endsWith('/nodes')) return page(nodes);
    if (path.endsWith('/node-groups')) return page(groups);
    if (path.endsWith('/members')) return { data: members.filter(m => m.group_id === path.split('/').at(-2)) };
    if (/\/(announcements|quota-policies|quota-grants|rollups)$/.test(path)) return page([]);
    if (path.endsWith('/routes')) {
      if (method === 'GET') return page(routes);
      if (method === 'POST') {
        const draft = JSON.parse(body);
        creates.push(draft);
        return { data: create(draft) };
      }
    }
    if (path.endsWith('/routes/batch') && method === 'POST') {
      const batch = JSON.parse(body);
      batches.push(batch);
      // Report a partial success once so the operator can retry the failed row in isolation.
      const results = batch.items.map((item, index) => index === 1 && batches.length === 1
        ? { index, ok: false } : { index, ok: true, route_id: create(item).id });
      return { data: { mode: batch.mode, results } };
    }
    const rule = routes.find(r => path.endsWith('/routes/' + r.id));
    if (rule && method === 'PUT') {
      const update = JSON.parse(body);
      updates.push(update);
      Object.assign(rule, update);
    }
    if (rule) return { data: rule };
  }
  return { api, requests, creates, routes, updates, batches, templates, changeTemplates };
}

// The panel returns one real hybrid group per new managed node. The
// private interconnect address is distinct from any client-facing name.
export function managedFixture() {
  const base = fixture();
  const nodes = [entry, exit, alternate].map((node, index) => ({
    ...node, public_addrs: [],
    tunnel_endpoint: { mode: 'auto_tls', addr: '10.20.1.' + (index + 1), port: 23000 + index },
  }));
  const groups = nodes.map((node, index) => ({
    ...ingress, id: uuid(30 + index), name: 'Group ' + index, public_addrs: [], role: 'hybrid',
  }));
  const members = nodes.map((node, index) => ({ node_id: node.id, group_id: groups[index].id }));
  function api(path, ...args) {
    const result = base.api(path, ...args);
    const replace = items => Object.assign(result.data, { items, total: items.length });
    if (path.endsWith('/nodes')) replace(nodes);
    if (path.endsWith('/node-groups')) replace(groups);
    if (path.endsWith('/members')) result.data = members.filter(m => m.group_id === path.split('/').at(-2));
    return result;
  }
  return { ...base, api, groups, nodes, members };
}
