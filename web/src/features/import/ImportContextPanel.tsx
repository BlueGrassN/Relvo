import { MapPin, Search } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '@/components/shared/FormField';
import type { NodeGroupResponse, NodeResponse } from '../routes/routesApi';
import { listNodes, type IngressGroupQuery } from './api';

const inputClass = 'rv-field';
const buttonClass = 'rv-btn shrink-0';

const PROTOCOLS = ['tcp', 'udp', 'tcp_udp'] as const;

export type IngressGroups =
  | { status: 'loading' | 'unavailable' }
  | { status: 'ready'; q: string; page: number; hasNext: boolean; items: readonly NodeGroupResponse[] };

export interface ImportContextPanelProps {
  workspaceId: string;
  defaultWorkspace?: string;
  onWorkspaceIdChange: (value: string) => void;
  ingressGroupId: string;
  onIngressGroupIdChange: (value: string) => void;
  groups: IngressGroups;
  onGroupSearch: (query: IngressGroupQuery) => void;
  pinnedNodeId: string;
  onPinnedNodeIdChange: (value: string) => void;
  defaultProtocol: string;
  sourceProtocol?: boolean;
  onDefaultProtocolChange: (value: string) => void;
  allowPrivateLan: boolean;
  onAllowPrivateLanChange: (value: boolean) => void;
}

type SelectedGroupLabel = Pick<NodeGroupResponse, 'id' | 'name'>;

export function retainedIngressGroupLabel(id: string, selected: SelectedGroupLabel | null, hint: string): string {
  // Keep the remembered name out of translation interpolation. React renders it as text.
  return selected?.id === id && selected.name ? `${selected.name} · ${hint}` : hint;
}

function IngressGroupPicker({ groups, ingressGroupId, onIngressGroupIdChange, onGroupSearch }: Pick<
  ImportContextPanelProps, 'groups' | 'ingressGroupId' | 'onIngressGroupIdChange' | 'onGroupSearch'
>) {
  const { t } = useTranslation('import');
  const [draft, setDraft] = useState('');
  const [selectedLabel, setSelectedLabel] = useState<SelectedGroupLabel | null>(null);
  const items = groups.status === 'ready' ? groups.items : [];
  const retain = ingressGroupId !== '' && !items.some((group) => group.id === ingressGroupId);
  const paginated = groups.status === 'ready' && Boolean(groups.q || groups.hasNext || groups.page > 1);

  // A controller-driven clear must also discard the old name, not just hide it.
  if (selectedLabel && selectedLabel.id !== ingressGroupId) setSelectedLabel(null);

  const changeGroup = (id: string) => {
    if (id === ingressGroupId) return;
    // Remember only the option actually picked from this authorized page.
    const picked = items.find((group) => group.id === id);
    setSelectedLabel(picked ? { id: picked.id, name: picked.name } : null);
    onIngressGroupIdChange(id);
  };

  return (
    <div className="min-w-0 space-y-2">
      <FormField id="imp-group" label={t('context.ingressGroup')}>
        <select
          id="imp-group" className={inputClass} value={ingressGroupId} aria-describedby="imp-group-status"
          onChange={(e) => changeGroup(e.target.value)}
        >
          <option value="">{t('context.ingressGroupNone')}</option>
          {retain ? (
            <option value={ingressGroupId}>
              {retainedIngressGroupLabel(ingressGroupId, selectedLabel, t('context.groupNotReturned', { id: ingressGroupId }))}
            </option>
          ) : null}
          {items.map((group) => (
            <option key={group.id} value={group.id}>{group.name}</option>
          ))}
        </select>
      </FormField>
      <details className="imp-search" hidden={!paginated && groups.status === 'ready' && items.length <= 6 && !retain}
        open={paginated || undefined}>
        <summary className="text-xs text-primary">{t('context.groupSearchLabel')}</summary>
        <form className="mt-2" onSubmit={(event) => {
          event.preventDefault();
          onGroupSearch({ q: draft, page: 1 });
        }}>
          <label htmlFor="imp-group-search" className="sr-only">{t('context.groupSearchLabel')}</label>
          <div className="flex gap-2">
            <div className="rv-input-icon flex-1">
              <Search aria-hidden />
              <input id="imp-group-search" type="search" className={inputClass} value={draft} onChange={(e) => setDraft(e.target.value)} />
            </div>
            <button type="submit" className={buttonClass}>{t('context.groupSearch')}</button>
          </div>
        </form>
      </details>
      <p id="imp-group-status" aria-live="polite" className="break-words text-xs text-muted-foreground">
        {groups.status === 'loading' ? t('context.groupsLoading') : null}
        {groups.status === 'unavailable' ? t('context.groupsUnavailable') : null}
        {groups.status === 'ready' && paginated
          ? groups.q ? t('context.groupSearchPage', { q: groups.q, page: groups.page }) : t('context.groupPage', { page: groups.page })
          : null}
        {groups.status === 'ready' && !items.length && <span className="block">{t('context.groupPageEmpty')}</span>}
      </p>
      {groups.status === 'ready' && (groups.page > 1 || groups.hasNext) ? (
        <div className="flex flex-wrap gap-2">
          <button
            type="button" className={buttonClass} disabled={groups.page <= 1}
            onClick={() => onGroupSearch({ q: groups.q, page: groups.page - 1 })}
          >
            {t('context.groupPrevious')}
          </button>
          <button
            type="button" className={buttonClass} disabled={!groups.hasNext}
            onClick={() => onGroupSearch({ q: groups.q, page: groups.page + 1 })}
          >
            {t('context.groupNext')}
          </button>
        </div>
      ) : null}
    </div>
  );
}

function ImportNodePicker({ pinnedNodeId, onPinnedNodeIdChange }: Pick<ImportContextPanelProps,
  'pinnedNodeId' | 'onPinnedNodeIdChange'>) {
  const { t } = useTranslation('import');
  const [manual, setManual] = useState(false);
  const [nodes, setNodes] = useState<NodeResponse[] | null>();
  useEffect(() => {
    let active = true;
    void listNodes().then(
      (page) => { if (active) setNodes(page.items); },
      () => { if (active) setNodes(null); },
    );
    return () => { active = false; };
  }, []);
  const byId = manual || nodes === null;
  return (
    <div className="space-y-2">
      <FormField id="imp-pinned" label={t(byId ? 'context.pinnedId' : 'context.pinnedNode')}>
        {byId ? <input id="imp-pinned" className={inputClass} value={pinnedNodeId}
          onChange={(event) => onPinnedNodeIdChange(event.target.value)} /> :
          <select id="imp-pinned" className={inputClass} value={pinnedNodeId} disabled={!nodes}
            onChange={(event) => onPinnedNodeIdChange(event.target.value)}>
            <option value="">{t('context.noPin')}</option>
            {pinnedNodeId && !nodes?.some(n => n.id === pinnedNodeId) &&
              <option value={pinnedNodeId}>{t('context.retainedPin', { id: pinnedNodeId })}</option>}
            {nodes?.map(n => <option value={n.id} key={n.id}>{n.name}</option>)}
          </select>}
      </FormField>
      {nodes === null ? <p className="text-xs text-danger">{t('context.nodesError')}</p> :
        <button type="button" className="text-xs text-primary" onClick={() => setManual(!manual)}>
          {t(manual ? 'context.chooseNode' : 'context.byId')}
        </button>}
    </div>
  );
}

/**
 * Placement fields mirror Rust `ImportContext`. Users can edit the
 * workspace ID prefilled from `me.tenant_id`, select an ingress group
 * or pin a node, and choose a default protocol. The group selector
 * shows an unavailable message when the node-group request fails.
 */
export function ImportContextPanel(props: ImportContextPanelProps) {
  const { t } = useTranslation('import');
  const useCurrent = props.defaultWorkspace && props.defaultWorkspace === props.workspaceId;
  return (
    <section aria-label={t('context.title')} className="imp-panel">
      <h2 className="imp-heading"><MapPin size={19} aria-hidden />{t('context.title')}</h2>
      <div className="grid gap-4">
        <IngressGroupPicker
          groups={props.groups}
          ingressGroupId={props.ingressGroupId}
          onIngressGroupIdChange={props.onIngressGroupIdChange}
          onGroupSearch={props.onGroupSearch}
        />
        <div className="imp-placement">
          <ImportNodePicker pinnedNodeId={props.pinnedNodeId} onPinnedNodeIdChange={props.onPinnedNodeIdChange} />
          {props.sourceProtocol ? (
            <div className="space-y-1">
              <p className="rv-label">{t('context.sourceProtocol')}</p>
              <p className="text-xs text-muted-foreground">{t('context.auroraProtocol')}</p>
            </div>
          ) : (
            <FormField id="imp-protocol" label={t('context.defaultProtocol')}>
              <select id="imp-protocol" className={inputClass} value={props.defaultProtocol} onChange={(e) => props.onDefaultProtocolChange(e.target.value)}>
                {PROTOCOLS.map((p) => (
                  <option key={p} value={p}>{p.toUpperCase().replace('_', '+')}</option>
                ))}
              </select>
            </FormField>
          )}
        </div>
        <details className="imp-advanced" open={!useCurrent || props.allowPrivateLan || undefined}>
          <summary className="cursor-pointer text-sm text-primary">
            {t('context.extra')}
            {!useCurrent && <span className="rv-badge ml-2">{t('context.workspaceId')}</span>}
            {props.allowPrivateLan && <span className="rv-badge ml-2">{t('context.allowPrivateLan')}</span>}
          </summary>
          <FormField id="imp-workspace" label={t('context.workspaceId')} hint={t('context.workspaceHint')}>
            <input id="imp-workspace" className={inputClass} value={props.workspaceId} onChange={(e) => props.onWorkspaceIdChange(e.target.value)} />
          </FormField>
          <label className="mt-4 flex items-start gap-2 text-sm">
            <input type="checkbox" checked={props.allowPrivateLan} onChange={(e) => props.onAllowPrivateLanChange(e.target.checked)} className="mt-0.5 size-4 shrink-0" />
            <span>
              {t('context.allowPrivateLan')}
              <span className="block text-xs text-muted-foreground">{t('context.allowPrivateLanHint')}</span>
            </span>
          </label>
        </details>
      </div>
    </section>
  );
}
