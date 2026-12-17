import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../RuleField';
import type { RouteFormState } from '../routeForm';
import { entryOptions } from './entries';
import type { PathInventory } from './inventory';
import { NodeChoices } from './PathFields';

interface Props {
  inventory?: PathInventory;
  form: RouteFormState;
  patch: (fields: Partial<RouteFormState>) => void;
  children: ReactNode;
  id: string;
  error?: string;
  exclude?: string[];
}

// Only simplify new direct rules. Keep the explicit group editor for
// handoffs, existing rules and accounts with no verified node directory.
export function DirectEntry({ inventory, form, patch, children, id, error, exclude }: Props) {
  const { t } = useTranslation('paths');
  if (!inventory) return children;
  const { nodes, choices, entry } = entryOptions(inventory);
  if (!nodes.length) return children;
  const pin = form.pinned_ingress_node_id;
  const group = form.ingress_group_id;
  const name = inventory.groups.find(g => g.id === group)?.name;
  return (
    <div className="min-w-0 space-y-1">
      <FormField id={id} label={t('pin')} error={error}>
        <select id={id} className="rv-field" value={pin} onChange={e => {
          const chosen = entry(e.target.value);
          patch({ ingress_group_id: chosen.group, pinned_ingress_node_id: chosen.pin });
        }}>
          <NodeChoices nodes={exclude ? nodes.filter(node => !exclude.includes(node.id) || node.id === pin) : nodes} selected={pin} empty={group && !pin ? t('allIn', { name: name ?? t('missing') }) : t('pickEntry')} />
        </select>
      </FormField>
      <details className="rt-path-options" open={choices(pin).length > 1 || undefined}>
        <summary>{t('entryOptions')}</summary>
        {choices(pin).length > 1 && <p className="pb-2">{t('multiple')}</p>}
        {children}
      </details>
    </div>
  );
}
