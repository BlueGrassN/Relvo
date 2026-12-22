import { useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../RuleField';
import { emptyHop, hopLimit, type RouteFormState } from '../routeForm';
import type { RouteResponse } from '../routesApi';
import { catalogScope } from './catalog';
import { useCatalog } from './useCatalog';
import { inventoryIssue, type NamedPath, type PathInventory } from './inventory';
import { LegFields, Preview, SetupHint } from './PathFields';
import { RulePathFields } from './RulePathFields';
import { PathManagerButton } from './PathManager';
import { effectivePath, existingSelection, pathIssue, pathPatch, protectedPath, samePath, type PathSelection } from './selection';

interface PickerProps {
  inventory: PathInventory;
  form: RouteFormState;
  initial?: RouteResponse | null;
  selection: PathSelection | null;
  onSelect: (selection: PathSelection | null, patch: Partial<RouteFormState>) => void;
  batch?: boolean;
  inlineRule?: { entry: ReactNode; onSaving: (busy: boolean) => void; submitted: boolean };
}

export function PathPicker({ inventory, form, initial, selection, onSelect, batch, inlineRule }: PickerProps) {
  const { t } = useTranslation('paths');
  const id = useId();
  const scope = catalogScope(inventory.userId, form.workspace_id);
  const catalog = useCatalog(scope, inventory.maxHops);
  const { paths, issue: catalogIssue } = catalog.current;
  const [message, setMessage] = useState<string | null>(null);
  const locked = protectedPath(form, initial);
  const mismatch = selection && selection.scope !== scope;
  const current = scope && !batch ? existingSelection(scope, form, initial) : null;
  const selected = mismatch ? null : selection;
  const displayed = selected ?? current;
  const path = displayed && effectivePath(displayed);
  const original = displayed?.path.legs.at(-1);
  const editor = inventory.pathEditor;
  const custom = editor && form.hops.some(hop => hop.scheme === editor.scheme);
  const pin = initial?.pinned_ingress_node_id || (!selection && !inlineRule && form.pinned_ingress_node_id) || undefined;
  const issue = pathIssue(form, selection, inventory, initial);
  const apply = (next: PathSelection) => {
    if (locked) return setMessage('errors.protected');
    if (pin && pin !== next.path.pin) return setMessage('errors.pinnedEdit');
    setMessage(null);
    onSelect(next, pathPatch(next));
  };
  const choose = (value: string) => {
    setMessage(null);
    if (value === 'manual') {
      onSelect(null, form.hops.length ? {} : { link_mode: 'single', hops: [emptyHop()] });
    } else if (value === 'direct' && !locked && inlineRule && selected) {
      apply({ scope: selected.scope, path: { ...effectivePath(selected), name: '' } });
    } else if (value === 'direct' && !locked) {
      const reset = selection && !initial && !inlineRule ? { ingress_group_id: '', pinned_ingress_node_id: '' } : {};
      onSelect(null, { ...reset, link_mode: 'direct', hops: [] });
    } else {
      const saved = paths.find(p => 'saved/' + p.name === value);
      if (scope && saved) apply({ scope, path: saved });
    }
  };
  const changeExits = (legs: NamedPath['legs']) => {
    if (legs.length === 1 && !legs[0].nodeId) return choose('direct');
    if (scope) apply({ scope, path: { name: '', group: form.ingress_group_id, pin: form.pinned_ingress_node_id, legs } });
  };
  const optionIssue = (p: NamedPath) => inventoryIssue(p, inventory) || (pin && pin !== p.pin && 'errors.pinnedEdit');
  const choice = selected && paths.find(p => samePath(p, selected.path));
  const activeChoice = choice && !optionIssue(choice) ? 'saved/' + choice.name : 'active';
  const value = mismatch ? 'unavailable' : inlineRule && !selected?.path.name ? 'direct'
    : selected ? activeChoice : form.hops.length ? 'manual' : 'direct';
  const pendingChoice = inlineRule && !inlineRule.submitted
    && (issue === 'errors.choose' || issue === 'errors.group' || issue === 'errors.address');
  return (
    <div className="grid gap-2">
      {(!inlineRule || paths.length > 0 || selected?.path.name || mismatch) && <div className="rt-path-picker">
        <FormField id={id} label={t(inlineRule ? 'selectPath' : 'choose')}>
          <select className="rv-field" id={id} value={value} onChange={e => choose(e.target.value)}>
            <option value="direct" disabled={locked}>{t(inlineRule ? 'byNode' : 'direct')}</option>
            {mismatch && <option value="unavailable" disabled>{t('missing')}</option>}
            {selected && value === 'active' && <option value="active" disabled>{selected.path.name ? t('snapshot', { name: selected.path.name }) : t('copy')}</option>}
            {!!paths.length && <optgroup label={t('saved')}>
              {paths.map(item => {
                const invalid = optionIssue(item);
                return <option key={item.name} value={'saved/' + item.name} disabled={locked || Boolean(invalid)}>
                  {item.name}{invalid ? ' · ' + t(invalid) : ''}
                </option>;
              })}
            </optgroup>}
            {!batch && !inlineRule && !custom && <option value="manual">{t('manual')}</option>}
          </select>
        </FormField>
        {!inlineRule && <PathManagerButton inline inventory={inventory} workspaceId={form.workspace_id} onUse={locked ? undefined : apply} pin={pin} />}
      </div>}
      {inlineRule && scope && <RulePathFields inventory={inventory} scope={scope} form={form} catalog={catalog}
        selection={selected} entry={inlineRule.entry} onSaving={inlineRule.onSaving} onSelect={onSelect} />}
      {editor?.hop && !batch && !custom && (!form.hops.length || selection) && <editor.hop.Launch form={form}
        onChange={hops => onSelect(null, { hops, link_mode: hops.length === 1 ? 'single' : 'multi' })} />}
      {!inventory.pending && inventory.retry && <SetupHint issue="errors.inventory" retry={inventory.retry} />}
      {!inlineRule && !batch && scope && !locked && editor && !form.hops.some(h => h.extension !== undefined) && <>
        {custom && path && <editor.Fields inventory={inventory} path={path} onChange={changeExits} />}
        <editor.Toggle inventory={inventory} form={form} onChange={changeExits} />
      </>}
      {!inlineRule && !custom && path && displayed && original && <>
        {batch && <Preview inventory={inventory} path={path} />}
        <LegFields inventory={inventory} path={path} index={path.legs.length - 1} batch={batch}
          original={original} onChange={exit => apply({ ...displayed, exit })} />
        {displayed.exit && <p className="text-xs text-muted-foreground">{t(batch ? 'batchOverride' : 'override')}</p>}
      </>}
      {locked && <p className="text-xs text-muted-foreground">{t('errors.protected')}</p>}
      {catalogIssue && <p className="text-xs text-muted-foreground">{t(catalogIssue)}</p>}
      {!pendingChoice && (issue || message) && <p role="alert" tabIndex={-1} className="rt-error">{issue === 'errors.count' ? t('routes:validation.maxHops', { max: hopLimit(form, inventory.maxHops, initial) }) : t(issue || message || '')}</p>}
    </div>
  );
}
