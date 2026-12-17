import { Split } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../RuleField';
import type { RouteFormState } from '../routeForm';
import { exitMembers, legOptions, nodeLeg, type Leg, type NamedPath, type PathInventory } from './inventory';
import { NodeChoices } from './PathFields';

interface Props {
  inventory: PathInventory;
  onChange: (legs: Leg[]) => void;
}

export function WeightedToggle({ inventory, form, onChange }: Props & { form: RouteFormState }) {
  const { t } = useTranslation('paths');
  if (!inventory.weightedExits) return null;
  const [first] = form.hops;
  const node = inventory.nodes.find(n => n.id === first?.node_id);
  const active = first?.scheme === 'weighted_tls';
  if (!active && (form.direction !== 'forward' || form.protocol !== 'tcp' || form.matcher_type !== 'port'
    || form.targets.length !== 1 || form.egress_bind_ip_override.trim() || form.hops.length > 1
    || (first && (first.scheme !== 'tls' || first.endpoint !== nodeLeg(node).endpoint)))) return null;
  return (
    <button type="button" className="rt-weighted inline-flex items-center gap-1 text-sm text-primary" onClick={() => onChange(active
      ? [nodeLeg(node)] : [nodeLeg(node, 'weighted_tls'), nodeLeg(undefined, 'weighted_tls')])}>
      <Split aria-hidden size={16} />{t(active ? 'singleExit' : 'weightedExits')}
    </button>
  );
}

export function WeightedFields({ inventory, path, onChange }: Props & { path: NamedPath }) {
  const { t } = useTranslation('paths');
  const members = exitMembers(inventory);
  return <>
    {path.legs.map((leg, i) => {
      const id = 'weighted-exit-' + i;
      const choices = legOptions(inventory, path, i);
      const member = members.get(leg.nodeId);
      const group = inventory.groups.find(g => g.id === member?.group_id);
      const choose = (nodeId: string) => onChange(path.legs.map((other, index) => i === index
        ? nodeLeg(choices.find(n => n.id === nodeId), 'weighted_tls') : other));
      return <FormField key={id} id={id} label={t('weightedExit', { n: i + 1 })}
        hint={member && group ? t('weightedShare', { group: group.name, weight: member.weight }) : undefined}>
        <select id={id} className="rv-field" value={leg.nodeId} onChange={event => choose(event.target.value)}>
          <NodeChoices nodes={choices} selected={leg.nodeId} empty={t('pickExit')} />
        </select>
      </FormField>;
    })}
    <p className="col-span-full text-xs text-muted-foreground">{t('weightedHint')}</p>
  </>;
}
