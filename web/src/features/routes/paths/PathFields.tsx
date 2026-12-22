import { ArrowRight, CirclePlus, Settings2, Trash2, Waypoints } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useInRouterContext } from 'react-router';
import { FormField } from '../RuleField';
import { formatMultiplier, MAX_HOPS } from '../routeForm';
import type { NodeResponse } from '../routesApi';
import { entryOptions } from './entries';
import { hasIngressAddress, ingressNodes, legOptions, managedListener, nativeTransport, transportOptions, nodeLeg, type Leg, type NamedPath, type PathInventory } from './inventory';
import './paths.css';

interface PathProps {
  inventory: PathInventory;
  path: NamedPath;
}

export function Preview({ inventory, path }: PathProps) {
  const { t } = useTranslation('paths');
  const node = (id: string) => inventory.nodes.find(n => n.id === id)?.name ?? (id ? t('missing') : '…');
  const start = path.pin ? node(path.pin) : inventory.groups.find(g => g.id === path.group)?.name ?? t('pin');
  return (
    <ol className="rt-path-preview" aria-label={t('preview')}>
      <li><Waypoints aria-hidden /><bdi>{start}</bdi></li>
      {path.legs.map((leg, index) => (
        <li key={index}><ArrowRight aria-hidden /><bdi>{node(leg.nodeId)}</bdi></li>
      ))}
    </ol>
  );
}

export function SetupHint({ issue, node, retry }: { issue: string; node?: NodeResponse; retry?: () => void }) {
  const { t } = useTranslation('paths');
  const routed = useInRouterContext();
  const nodes = issue === 'errors.enroll' || issue === 'errors.ingressAddress';
  const groups = ['roles', 'errors.group', 'errors.pin', 'errors.ingress', 'errors.exit', 'errors.relay', 'needExit', 'needRelay'].includes(issue);
  const href = node ? '/nodes?edit=' + encodeURIComponent(node.id) : nodes ? '/nodes' : '/nodes?tab=groups';
  return (
    <p className="rt-info" role="status">
      {t(issue)} {routed && (nodes || groups || node) && <Link className="font-semibold text-primary underline"
        to={href}>{node ? t('complete', { name: node.name }) : t(nodes ? 'nodes' : 'groups')}</Link>}
      {retry && <button type="button" className="rv-btn" onClick={retry}>{t('routes:drawer.retry')}</button>}
    </p>
  );
}

export function NodeChoices({ nodes, selected, empty, placeholderOnly }: { nodes: NodeResponse[]; selected: string; empty: string; placeholderOnly?: boolean }) {
  const { t } = useTranslation('paths');
  const names = new Set<string>();
  const repeated = new Set<string>();
  for (const n of nodes) {
    if (names.has(n.name)) repeated.add(n.name);
    names.add(n.name);
  }
  return <>
    <option value="" disabled={placeholderOnly}>{empty}</option>
    {selected && !nodes.some(n => n.id === selected) && <option value={selected} disabled>{t('missing')}</option>}
    {nodes.map(node => <option key={node.id} value={node.id}>
      {node.name}{repeated.has(node.name) ? ' · ' + node.id.slice(-8) : ''}{node.status === 'offline' ? ' · ' + t('offline') : ''}
    </option>)}
  </>;
}

interface LegProps extends PathProps {
  index: number;
  onChange: (leg: Leg) => void;
  remove?: () => void;
  original?: Leg;
  batch?: boolean;
  rule?: boolean;
}

export function LegFields({ inventory, path, index, onChange, remove, original, batch, rule }: LegProps) {
  const { t } = useTranslation('paths');
  const leg = path.legs[index];
  const exit = index === path.legs.length - 1;
  const id = rule ? (exit ? 'rule-exit' : 'rule-relay-' + index) : original ? 'rule-exit' : 'path-leg-' + index;
  const nodes = legOptions(inventory, path, index);
  const current = nodes.find(n => n.id === leg.nodeId);
  const fromNode = nodeLeg(current, leg.transport);
  const reset = original && (original.nodeId !== leg.nodeId || original.endpoint !== leg.endpoint
    || original.transport !== leg.transport || original.automatic !== leg.automatic);
  const select = (nodeId: string) => {
    if (nodeId === 'direct') onChange(nodeLeg());
    else if (original && original.nodeId === nodeId) onChange(original);
    else onChange(nodeLeg(nodes.find(n => n.id === nodeId), leg.transport));
  };
  const options = transportOptions(current, inventory, path.legs.length);
  const extension = !nativeTransport(leg.transport);
  const manual = current && !leg.automatic && !extension;
  const choose = (scheme: string) => {
    if (extension || leg.automatic || !leg.endpoint || !nativeTransport(scheme) || scheme === 'cdn_wss') onChange(nodeLeg(current, scheme));
    else onChange({ ...leg, transport: scheme });
  };
  const stale = current && leg.automatic && fromNode.endpoint !== leg.endpoint;
  const managed = managedListener(current) && nodeLeg(current).endpoint === leg.endpoint;
  const incompatible = managed && leg.transport !== 'tls';
  const custom = leg.transport !== 'tls' || (manual && leg.endpoint && fromNode.endpoint !== leg.endpoint);
  return (
    <div className="rt-path-leg">
      <div className="rt-path-pair">
        <FormField id={id} label={t(original && !rule ? (batch ? 'batchExit' : 'ruleExit') : exit ? 'exit' : 'relay', { n: index + 1 })}>
          <select className="rv-field" id={id} disabled={!nodes.length && !(rule && exit && (path.legs.length > 1 || !!leg.nodeId))} value={leg.nodeId} onChange={e => select(e.target.value)}>
            {rule && exit && path.legs.length > 1 && <option value="direct">{t('clearRelays')}</option>}
            <NodeChoices nodes={nodes} selected={leg.nodeId} placeholderOnly={rule && exit && path.legs.length > 1}
              empty={t(!exit ? 'pickRelay' : rule && path.legs.length === 1 ? 'sameExit' : 'pickExit')} />
          </select>
        </FormField>
        {remove && <button type="button" className="rv-icon-btn text-danger" title={t('removeRelay', { n: index + 1 })}
          aria-label={t('removeRelay', { n: index + 1 })} onClick={remove}><Trash2 aria-hidden /></button>}
        {reset && <button className="rv-btn text-xs" type="button" onClick={() => onChange(original)}>{t('restoreExit')}</button>}
      </div>
      {current && <>
        {leg.transport !== 'cdn_wss' && !fromNode.endpoint && !leg.endpoint && <SetupHint issue="missingAddress" node={current} />}
        {stale && <div className="rt-path-address">
          {fromNode.endpoint ? <button type="button" onClick={() => onChange(fromNode)}>{t('nodeEndpoint')}</button>
            : <SetupHint node={current} issue="missingAddress" />}
        </div>}
        <details className="rt-path-options" open={incompatible || stale || extension || (manual && leg.transport !== 'tls' && !leg.endpoint) || undefined}>
          <summary>{t(custom ? 'custom' : 'legOptions')}</summary>
          <div className="rt-path-address">
            <FormField id={id + '-transport'} label={t('transport')}>
              <select className="rv-field" id={id + '-transport'} value={leg.transport}
                onChange={e => choose(e.target.value)}>
                <option value="tls">TLS</option>
                <option value="wss" disabled={managed}>WSS</option>
                <option value="cdn_wss">{t('routes:scheme.cdn_wss')}</option>
                {options.map(o => <option key={o.scheme} value={o.scheme}>{o.label}</option>)}
                {extension && !options.some(o => o.scheme === leg.transport)
                  && <option value={leg.transport} disabled>{leg.transport} · {t('missing')}</option>}
              </select>
            </FormField>
            {manual
              ? <FormField id={id + '-endpoint'} label={t('endpoint')}
                hint={leg.transport === 'cdn_wss' || leg.transport === 'wss' ? t('routes:hops.webSocket') : undefined}>
                <input id={id + '-endpoint'} className="rv-field" placeholder="edge.example.com:8443" autoComplete="off"
                  value={leg.endpoint} maxLength={leg.transport === 'tls' ? 260 : 512} onChange={e => onChange({ ...leg, endpoint: e.target.value })} />
              </FormField>
              : <p><bdi className="font-mono">{leg.endpoint}</bdi></p>}
            {!manual && !extension && <button type="button" onClick={() => onChange({ ...leg, automatic: false })}>{t('editEndpoint')}</button>}
            {manual && fromNode.endpoint && <button type="button" onClick={() => onChange(fromNode)}>{t('nodeEndpoint')}</button>}
          </div>
          <p>{t(extension ? 'assigned' : managed ? 'errors.tls' : 'listener')}</p>
          {!managed && !extension && !options.length && !!inventory.transports?.length && path.legs.length === 1
            && <SetupHint issue="registerListener" node={current} />}
        </details>
      </>}
    </div>
  );
}

type Change = (values: Partial<NamedPath>) => void;

function EntryFields({ inventory, path, change }: PathProps & { change: Change }) {
  const { t, i18n } = useTranslation('paths');
  const { nodes, groups, choices, entry, dedicated } = entryOptions(inventory);
  const members = ingressNodes(inventory, path.group);
  const current = groups.find(g => g.id === path.group);
  const options = choices(path.pin);
  const chooseGroup = options.length > 1;
  const groupOnly = !path.pin && path.group;
  const used = new Set(path.legs.map(leg => leg.nodeId));
  const available = nodes.filter(node => !used.has(node.id) || node.id === path.pin);
  const label = (group: typeof groups[number]) =>
    group.name + ' · ' + formatMultiplier(group.multiplier_bps, i18n.language) + (dedicated(group) ? ' · ' + t('singleNode') : '');
  return <>
    <FormField id="path-entry" label={t('pin')}>
      <select id="path-entry" data-initial-focus className="rv-field" value={path.pin}
        onChange={e => change(entry(e.target.value))}>
        <NodeChoices nodes={available} selected={path.pin} empty={groupOnly ? t('allIn', { name: current?.name ?? t('missing') }) : t('pickEntry')} />
      </select>
    </FormField>
    {chooseGroup && <FormField id="path-membership" label={t('group')} hint={t('multiple')}>
      <select id="path-membership" className="rv-field" value={path.group} onChange={e => change({ group: e.target.value })}>
        <option value="">{t('pickGroup')}</option>
        {options.map(g => <option key={g.id} value={g.id}>{label(g)}</option>)}
      </select>
    </FormField>}
    <details className="rt-path-options" open={groupOnly ? true : undefined}>
      <summary><Settings2 size={14} aria-hidden />{t('entryOptions')}</summary>
      <div className="grid gap-3 sm:grid-cols-2">
        <FormField id="path-group" label={t('group')}>
          <select id="path-group" className="rv-field" value={path.group} onChange={e => change({ group: e.target.value, pin: '' })}>
            <option value="">{t('pickGroup')}</option>
            {path.group && !current && <option disabled value={path.group}>{t('missing')}</option>}
            {groups.map(group => <option key={group.id} value={group.id}>{label(group)}</option>)}
          </select>
        </FormField>
        <FormField id="path-pin" label={t('pin')}>
          <select id="path-pin" className="rv-field" value={path.pin} disabled={!path.group} onChange={e => change({ pin: e.target.value })}>
            <NodeChoices nodes={members} selected={path.pin} empty={t('all')} />
          </select>
        </FormField>
      </div>
    </details>
  </>;
}

export function PathFields({ inventory, path, onChange, hint }: PathProps & { hint: string | null; onChange: (next: NamedPath) => void }) {
  const { t } = useTranslation('paths');
  const change = (values: Partial<NamedPath>) => onChange({ ...path, ...values });
  const addRelay = () => change({ legs: [...path.legs.slice(0, -1), nodeLeg(), ...path.legs.slice(-1)] });
  const incomplete = hint === 'errors.ingressAddress'
    ? ingressNodes(inventory, path.group).find(n => (!path.pin || path.pin === n.id) && !hasIngressAddress(n)) : undefined;
  const emptyAddress = hint === 'errors.address' && path.legs.some(l => l.nodeId && !l.endpoint);
  return (
    <div className="rt-path-chain rv-enter">
      <EntryFields inventory={inventory} path={path} change={change} />
      {hint && !emptyAddress && <SetupHint issue={hint} node={incomplete} />}
      {path.legs.map((_, index) => (
        <LegFields key={index === path.legs.length - 1 ? 'exit' : index} inventory={inventory} path={path} index={index}
          onChange={next => change({ legs: path.legs.map((l, i) => i === index ? next : l) })}
          remove={index + 1 < path.legs.length ? () => change({ legs: path.legs.filter((_, i) => i !== index) }) : undefined} />
      ))}
      {path.legs.length < (inventory.maxHops ?? MAX_HOPS) && path.legs.every(l => nativeTransport(l.transport)) && <button type="button" className="rv-btn text-xs" onClick={addRelay}>
        <CirclePlus aria-hidden />{t('addRelay')}
      </button>}
      <FormField id="path-name" label={t('name')}>
        <input id="path-name" className="rv-field" autoComplete="off" maxLength={64} placeholder={t('example')}
          value={path.name} onChange={e => change({ name: e.target.value })} />
      </FormField>
      <Preview inventory={inventory} path={path} />
      <p className="text-xs text-muted-foreground">{t('afterSave')}</p>
    </div>
  );
}
