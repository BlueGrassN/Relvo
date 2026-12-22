import { CirclePlus, Network, Pencil, Trash2 } from 'lucide-react';
import { useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Panel, usePanel } from '../../../components/shared/Panel';
import { useInRouterContext, useLocation, useNavigate } from 'react-router';
import { entryOptions, suggestName } from './entries';
import { catalogScope, nameIssue } from './catalog';
import { useCatalog, type Catalog } from './useCatalog';
import { nodeLeg, inventoryIssue, type NamedPath, type PathInventory } from './inventory';
import { PathFields, Preview, SetupHint } from './PathFields';
import { draftIssue, setupIssue } from './readiness';
import type { PathSelection } from './selection';

interface ManagerProps {
  inventory: PathInventory;
  workspaceId?: string;
  onUse?: (next: PathSelection) => void;
  inline?: boolean;
  pin?: string;
}

export function PathManagerButton(props: ManagerProps) {
  const { t } = useTranslation('paths');
  const [opened, setOpened] = useState<string | null>(null);
  const scope = catalogScope(props.inventory.userId, props.workspaceId);
  const catalog = useCatalog(scope, props.inventory.maxHops).current;
  const routed = useInRouterContext();
  const label = t(!props.inline ? 'manage' : catalog.paths.length ? 'editList' : 'create');
  return (
    <>
      <button type="button" className="rv-btn" disabled={!scope} title={!scope ? t('errors.scope') : label}
        onClick={() => setOpened(scope)}>
        {props.inline && !catalog.paths.length ? <CirclePlus aria-hidden /> : <Network aria-hidden />}{label}
      </button>
      {routed && !props.inline && scope && <PathStart {...props} scope={scope} />}
      {opened && opened === scope && <Manager {...props} scope={opened} close={() => setOpened(null)} />}
    </>
  );
}

// Consume the node page handoff only when dismissed. No URL parameter can
// select a node, write the catalog or submit a rule.
function PathStart(props: ManagerProps & { scope: string }) {
  const location = useLocation();
  const navigate = useNavigate();
  const params = new URLSearchParams(location.search);
  if (params.get('open') !== 'paths') return null;
  const close = () => {
    params.delete('open');
    void navigate({ pathname: location.pathname, search: params.toString(), hash: location.hash }, { replace: true });
  };
  return <Manager key={props.scope} {...props} close={close} />;
}

// Keep a stable view while the operator edits. A concurrent catalog write
// fails the compare-before-save check instead of replacing another tab's work.
type Session = ManagerProps & { scope: string; close: () => void };

function Manager(props: Session) {
  const catalog = useCatalog(props.scope, props.inventory.maxHops);
  const panel = usePanel(props.close);
  const { t } = useTranslation('paths');
  if (catalog.current.issue === 'loading') {
    return <Panel panel={panel} title={t('manage')} icon={Network}>
      <div className="rv-panel-body" role="status">{t('loading')}</div>
    </Panel>;
  }
  return <Editor {...props} catalog={catalog} />;
}

function Editor({ inventory, scope, onUse, close, pin, catalog }: Session & { catalog: Catalog }) {
  const { t } = useTranslation('paths');
  const panel = usePanel(close);
  const [snapshot, setSnapshot] = useState(catalog.current);
  const [busy, setBusy] = useState(false);
  const writing = useRef(false);
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const [error, setError] = useState<string | null>(null);
  const outdated = !busy && !catalog.current.issue && snapshot.revision !== catalog.current.revision;
  const [remove, setRemove] = useState<string | null>(null);
  const create = (): NamedPath => ({
    name: '', group: '', pin: '', legs: [nodeLeg()],
  });
  const [record, setRecord] = useState<string | null>(null);
  const [draft, setDraft] = useState<NamedPath | null>(() =>
    snapshot.paths.length || snapshot.issue ? null : create());
  const body = useRef<HTMLDivElement>(null);
  const blocked = !draft ? null : inventory.retry ? 'errors.inventory' : inventory.pending ? 'loading'
    : !record ? setupIssue(inventory) : null;
  const missing = blocked === 'errors.ingressAddress' ? entryOptions(inventory).nodes[0] : undefined;
  const [autoName, setAutoName] = useState(true);
  const shown = draft && autoName ? { ...draft, name: suggestName(draft, inventory, snapshot.paths) } : draft;
  const hint = draft && !blocked && !error ? draftIssue(draft, inventory) : null;
  const editing = Boolean(draft && !blocked);
  useLayoutEffect(() => {
    const area = body.current;
    if (!area) return;
    const target = area.querySelector<HTMLElement>(error ? '[role="alert"]' : '[data-initial-focus]');
    target?.focus({ preventScroll: true });
    if (error) target?.scrollIntoView({ block: 'center' });
    else area.scrollTop = 0;
  }, [editing, error]);
  const edit = (path?: NamedPath) => {
    setRemove(null);
    setRecord(path?.name ?? null);
    setDraft(path ?? create());
    setAutoName(!path);
    setError(null);
  };
  const applyPath = (path: NamedPath) => {
    if (!onUse) return;
    const issue = inventoryIssue(path, inventory) || (pin && pin !== path.pin && 'errors.pinnedEdit');
    if (issue) return setError(issue);
    onUse({ scope, path });
    panel.close();
  };
  const persist = async (next: NamedPath[], apply?: NamedPath) => {
    if (writing.current) return;
    writing.current = true;
    setBusy(true);
    try {
      const issue = await catalog.save(snapshot, next);
      if (!mounted.current) return;
      if (issue) return setError(issue);
      if (apply) applyPath(apply);
      else panel.close();
    } finally {
      writing.current = false;
      if (mounted.current) setBusy(false);
    }
  };
  const reload = async () => {
    setBusy(true);
    const fresh = await catalog.reload();
    if (!mounted.current) return;
    setBusy(false);
    if (fresh.issue) return setError(fresh.issue);
    setSnapshot(fresh);
    setDraft(null);
    setRecord(null);
    setError(null);
    setRemove(null);
  };
  const save = (path: NamedPath, apply: boolean) => {
    const next = { ...path, name: path.name.trim() };
    const others = snapshot.paths.filter(p => p.name !== record);
    const issue = (!next.group && !next.pin ? 'errors.entry' : inventoryIssue(next, inventory)) || nameIssue(next.name, others)
      || (apply && pin && next.pin !== pin && 'errors.pinnedEdit');
    if (issue) return setError(issue);
    const paths = record ? snapshot.paths.map(p => p.name === record ? next : p) : [...others, next];
    void persist(paths, apply ? next : undefined);
  };
  const cancel = () => {
    if (draft && snapshot.paths.length) {
      setDraft(null);
      setError(null);
    } else panel.close();
  };
  const title = t(!draft ? 'manage' : record ? 'edit' : 'create');
  return (
    <Panel panel={panel} className="rt-modal" title={title} busy={busy} subtitle={snapshot.issue ? undefined : t('synced')} icon={Network}>
      <div className="rv-panel-body rt-modal-body" ref={body} inert={busy}>
        {outdated && !error && <p role="status" className="rt-error">{t('errors.concurrent')}</p>}
        {snapshot.issue && <p role="alert" tabIndex={-1} className="rt-error">{t(snapshot.issue)}</p>}
        {blocked ? <SetupHint issue={blocked} node={missing} retry={inventory.retry} /> : shown ?
          <PathFields hint={hint} inventory={inventory} path={shown} onChange={next => {
            if (shown.name !== next.name) setAutoName(false);
            setDraft(next);
            setError(null);
          }} />
          : <ul className="rt-path-list">
            {snapshot.paths.map(path => {
              const issue = inventoryIssue(path, inventory) || (pin && path.pin !== pin ? 'errors.pinnedEdit' : null);
              return <li key={path.name}>
                <div className="rt-path-actions">
                  <strong><bdi>{path.name}</bdi></strong>
                  <button className="rv-icon-btn" type="button" aria-label={t('editName', { name: path.name })}
                    title={t('edit')} onClick={() => edit(path)}><Pencil aria-hidden /></button>
                  <button className="rv-icon-btn text-danger" type="button" aria-label={t('deleteName', { name: path.name })}
                    title={t('delete')} onClick={() => setRemove(path.name)}><Trash2 aria-hidden /></button>
                  {onUse && <button type="button" className="rv-btn rv-primary" disabled={Boolean(issue)}
                    onClick={() => applyPath(path)}>{t('use')}</button>}
                </div>
                <Preview path={path} inventory={inventory} />
                {issue && <p className="text-xs text-danger">{t(issue)}</p>}
                {remove === path.name && <div className="rt-path-actions">
                  <p>{t('confirmDelete')}</p>
                  <button type="button" className="rv-btn" onClick={() => setRemove(null)}>{t('cancel')}</button>
                  <button type="button" className="rv-btn text-danger" onClick={() => {
                    void persist(snapshot.paths.filter(p => p.name !== path.name));
                  }}>{t('delete')}</button>
                </div>}
              </li>;
            })}
          </ul>}
        {error && !blocked && <p tabIndex={-1} role="alert" className="rt-error">{t(error)}</p>}
      </div>
      <footer className="rv-panel-foot" inert={busy}>
        <button className="rv-btn" type="button" onClick={cancel}>{t(editing ? 'cancel' : 'close')}</button>
        {(outdated || error || snapshot.issue) &&
          <button type="button" className="rv-btn" onClick={() => void reload()}>{t('reload')}</button>}
        {!snapshot.issue && !blocked && (shown ? <>
          <button type="button" className="rv-btn" onClick={() => save(shown, false)}>{t('save')}</button>
          {onUse && <button type="button" className="rv-btn rv-primary" onClick={() => save(shown, true)}>{t('saveUse')}</button>}
        </> :
        <button type="button" className="rv-btn rv-primary" onClick={() => edit()}><CirclePlus aria-hidden />{t('create')}</button>)}
      </footer>
    </Panel>
  );
}
