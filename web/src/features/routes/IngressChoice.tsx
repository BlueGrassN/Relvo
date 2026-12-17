import { useEffect, useRef } from 'react';
import { Link, useInRouterContext, useLocation, useNavigate } from 'react-router';
import { useTranslation } from 'react-i18next';
import { IngressPages } from '../portal/IngressPages';
import type { MemberIngress } from '../portal/memberIngress';
import type { PathInventory } from './paths/inventory';
import { entryOptions, isIngress } from './paths/entries';
import { FormField } from './RuleField';
import type { RouteFormState } from './routeForm';
import type { RouteResponse } from './routesApi';

export { isIngress };

export function NoIngress({ portal, loading, retry, emptyNodes }: {
  portal: boolean; emptyNodes?: boolean; loading?: boolean; retry?: () => void;
}) {
  const { t } = useTranslation('routes');
  const routed = useInRouterContext();
  return (
    <div className="rt-info space-y-2" role="status">
      <p>{t(loading ? 'wizard.loading' : portal ? 'wizard.askGroup' :
        retry ? 'wizard.groupError' : emptyNodes ? 'wizard.needNode' : 'wizard.needGroup')}</p>
      {retry && !loading ? <button type="button" className="rv-btn" onClick={retry}>{t('drawer.retry')}</button> : null}
      {!portal && routed && !loading && !retry ?
        <Link to={emptyNodes ? '/nodes?create=1' : '/nodes?tab=groups'} className="rv-btn">{t(emptyNodes ? 'wizard.addNode' : 'wizard.manageGroups')}</Link> : null}
    </div>
  );
}

/** A handoff can only select a group returned by the current authorized read. */
export function GroupStart({ inventory, ready, start }: {
  inventory: PathInventory;
  ready: boolean;
  start: (group?: string, node?: string) => void;
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const handled = useRef<string | null>(null);
  useEffect(() => {
    const query = new URLSearchParams(location.search);
    const groupId = location.state?.ingressGroupId;
    const nodeId = location.state?.ingressNodeId;
    const firstRule = location.state?.firstRule === true;
    if (handled.current === location.key || query.get('open') === 'paths') return;
    if (query.get('create') !== '1' && typeof groupId !== 'string' && typeof nodeId !== 'string') return;
    if (!ready || ((firstRule || typeof nodeId === 'string') && inventory.pending)) return;

    handled.current = location.key;
    query.delete('create');
    void navigate({ pathname: location.pathname, search: query.toString(), hash: location.hash },
      { replace: true, state: null });
    const group = inventory.groups.find(g => isIngress(g) && g.id === groupId);
    // The overview only checks a few groups. Recheck the full directory before
    // suggesting a single node, and leave ambiguous billing choices to the user.
    if (firstRule) {
      if (!group || inventory.retry) return start();
      const { groups, dedicated, nodes, entry } = entryOptions(inventory);
      if (groups.length !== 1) return start();
      const member = nodes.find(n => n.status === 'online' && entry(n.id).group === group.id);
      return start(group.id, dedicated(group) ? member?.id : undefined);
    }
    if (group) return start(group.id);
    if (typeof nodeId === 'string' && !inventory.retry) {
      const { nodes, entry } = entryOptions(inventory);
      const node = nodes.find(n => n.id === nodeId);
      if (node) return start(entry(node.id).group, node.id);
    }
    start();
  }, [inventory, ready, start, location, navigate]);
  return null;
}

export function ReuseIngress({ source, selected, onSelect, patch, error }: {
  source: MemberIngress;
  selected?: RouteResponse;
  onSelect: (id: string) => void;
  patch: (value: Partial<RouteFormState>) => void;
  error?: string;
}) {
  const { t } = useTranslation('routes');
  const { routes } = source;
  return <>
    <FormField id="wiz-ingress" label={t('portal.reuse.label')} hint={t('portal.reuse.hint')} error={error}>
      <select id="wiz-ingress" className="rv-field" value={selected?.id ?? ''} onChange={(e) => {
        const source = routes.find(rule => rule.id === e.target.value);
        onSelect(source?.id ?? '');
        patch({ ingress_group_id: source?.ingress_group_id ?? '', pinned_ingress_node_id: source?.pinned_ingress_node_id ?? '' });
      }}>
        <option value="">{t('portal.reuse.choose')}</option>
        {routes.map(rule => <option key={rule.id} value={rule.id}>
          {rule.remark} · {t('protocol.' + rule.protocol)} · {rule.listen_port_start}
        </option>)}
      </select>
    </FormField>
    <IngressPages source={source} reset={() => {
      onSelect('');
      patch({ ingress_group_id: '', pinned_ingress_node_id: '' });
    }} />
  </>;
}
