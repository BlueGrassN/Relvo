import { BookmarkPlus, Check, CirclePlus } from 'lucide-react';
import { useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { hopLimit, type RouteFormState } from '../routeForm';
import { nameIssue } from './catalog';
import { suggestName } from './entries';
import { inventoryIssue, nativeTransport, nodeLeg, type NamedPath, type PathInventory } from './inventory';
import { LegFields, SetupHint } from './PathFields';
import { draftIssue, setupIssue } from './readiness';
import { effectivePath, pathPatch, samePath, type PathSelection } from './selection';
import type { Catalog } from './useCatalog';

interface Props {
  inventory: PathInventory;
  scope: string;
  catalog: Catalog;
  form: RouteFormState;
  selection: PathSelection | null;
  entry: ReactNode;
  onSelect: (next: PathSelection | null, patch: Partial<RouteFormState>) => void;
  onSaving: (busy: boolean) => void;
}

// Direct forwarding has no stored hops. Its empty exit is a UI choice only.
// Selecting a node adopts its advertised listener. A relay precedes the exit.
export function RulePathFields({ inventory, scope, catalog, form, selection, entry, onSelect, onSaving }: Props) {
  const { t } = useTranslation('paths');
  const [failure, setFailure] = useState<string | null>(null);
  const writing = useRef(false);
  const { paths, issue } = catalog.current;
  const path: NamedPath = selection ? effectivePath(selection) : {
    name: '', group: form.ingress_group_id, pin: form.pinned_ingress_node_id, legs: [nodeLeg()],
  };
  const { legs } = path;
  const editor = inventory.pathEditor;
  const custom = editor && legs.some(leg => leg.transport === editor.scheme);
  const original = selection?.path.name ? selection.path.legs.at(-1) : undefined;
  const matching = selection && paths.find(item => samePath(item, { ...path, name: item.name }));
  const valid = selection && !inventoryIssue(path, inventory);
  const ready = !inventory.pending && !inventory.retry;
  const hint = ready && selection && (setupIssue(inventory) || (!custom && draftIssue(path, inventory)));
  const limit = hopLimit(form, inventory.maxHops);
  const fixed = legs.every(leg => nativeTransport(leg.transport));
  const canAdd = legs.length < limit && fixed;
  const apply = (next: PathSelection) => {
    setFailure(null);
    onSelect(next, pathPatch(next));
  };
  const change = (next: NamedPath['legs']) => {
    if (next.length === 1 && !next[0].nodeId) {
      setFailure(null);
      onSelect(null, { link_mode: 'direct', hops: [] });
    } else {
      apply({ scope, path: { ...path, name: '', legs: next } });
    }
  };
  const save = async () => {
    if (writing.current || !valid || issue || matching) return;
    const name = suggestName(path, inventory, paths);
    const invalid = nameIssue(name, paths);
    if (invalid) return setFailure(invalid);
    const next = { ...path, name };
    writing.current = true;
    onSaving(true);
    try {
      // Saving a path never creates a rule or changes an existing template.
      const error = await catalog.save(catalog.current, [...paths, next]);
      if (error) setFailure(error);
      else apply({ scope, path: next });
    } finally {
      writing.current = false;
      onSaving(false);
    }
  };
  return (
    <div className="rt-inline-path">
      <div className="rt-rule-nodes">
        {entry}
        {custom ? <editor.Fields inventory={inventory} path={path} onChange={change} /> : legs.map((_, index) => {
          const exit = index === legs.length - 1;
          return <LegFields key={exit ? 'exit' : index} inventory={inventory} path={path} index={index}
            rule original={exit ? original : undefined}
            onChange={next => {
              if (exit && !next.nodeId) change([nodeLeg()]);
              else if (exit && original && selection) apply({ ...selection, exit: next === original ? undefined : next });
              else change(legs.map((other, i) => index === i ? next : other));
            }}
            remove={exit ? undefined : () => change(legs.filter((_, i) => i !== index))} />;
        })}
      </div>
      <div className="rt-rule-tools">
        {editor && <editor.Toggle inventory={inventory} form={form} onChange={change} />}
        {canAdd && <button className="rt-add-relay" type="button"
          onClick={() => change([...legs.slice(0, -1), nodeLeg(), ...legs.slice(-1)])}>
          <CirclePlus aria-hidden />{t(legs.length === 2 ? 'addSecond' : 'addRelay')}
        </button>}
        {selection && fixed && <small>{t('hopCount', { count: legs.length, max: limit })}</small>}
        {!custom && valid && !issue && (matching ?
          <span role="status"><Check aria-hidden />{t('savedPath')}</span> :
          <button className="rt-save-path" type="button" onClick={() => void save()}>
            <BookmarkPlus aria-hidden />{t('savePath')}
          </button>)}
      </div>
      {hint && hint !== 'errors.address' && <SetupHint issue={hint} />}
      {selection?.exit && <p className="text-xs text-muted-foreground">{t('override')}</p>}
      {failure && <p className="rt-error" role="alert">{t(failure)}{' '}
        <button className="rv-btn" type="button" onClick={async () => {
          const fresh = await catalog.reload();
          setFailure(fresh.issue);
        }}>{t('reload')}</button>
      </p>}
    </div>
  );
}
