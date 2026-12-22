import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CheckSquare, ChevronRight, ListFilter, Pencil, Search, Waypoints } from 'lucide-react';
import { DataTable, type DataTableColumn } from '@/components/shared/DataTable';
import { RuleAddress, RulePath, RuleSpeed } from './console/RuleSummary';
import { RuleName, RuleState, RuleTraffic } from './RuleDisplay';
import { ruleManagement } from './routeAccess';
import type { ReuseDraft } from './console/routing';
import type { NodeGroupResponse, NodeResponse, RouteFilters, RouteResponse } from './routesApi';

interface Props {
  rows: readonly RouteResponse[];
  groups: readonly NodeGroupResponse[];
  nodes: NodeResponse[];
  onCreate?: () => void;
  onEdit: (rule: RouteResponse) => void;
  onOpen: (id: string) => void;
  reuse?: ReadonlyMap<string, ReuseDraft>;
  onReuse?: (draft: ReuseDraft) => void;
  onCopy: (address: string | null) => void;
  selection: ReadonlySet<string>;
  select: (keys: ReadonlySet<string>) => void;
  filters: RouteFilters;
  onFilter: (next: RouteFilters) => void;
  search: string;
  onSearch: (query: string) => void;
  pagination: {
    page: number;
    perPage: number;
    total: number;
    onPageChange: (next: number) => void;
    onPerPageChange: (next: number) => void;
  };
  loading: boolean;
  error?: string;
  retry: () => void;
}

const states = ['active', 'suspended', 'expired_suspended', 'quota_exceeded', 'suspended_extension'] as const;
const protocols = ['tcp', 'udp', 'tcp_udp'] as const;
const canSelect = (row: RouteResponse) => !ruleManagement(row);

export function RuleList({
  rows, groups, nodes, selection, select, onCreate, onEdit, onOpen, onCopy, reuse, onReuse,
  filters, onFilter, search, onSearch, pagination, loading, error, retry,
}: Props) {
  const { t } = useTranslation('routes');
  const filterId = useId();
  const [showFilters, setShowFilters] = useState(false);
  const { protocol = '', lifecycle_state: state = '' } = filters;
  const selectable = rows.filter(canSelect);
  const allSelected = selectable.length > 0 && selectable.every((r) => selection.has(r.id));
  const togglePage = () => {
    const next = new Set(selection);
    for (const row of selectable) {
      if (allSelected) next.delete(row.id);
      else next.add(row.id);
    }
    select(next);
  };
  const reset = () => {
    onFilter({});
    onSearch('');
  };
  const columns: DataTableColumn<RouteResponse>[] = [
    {
      key: 'name', header: t('columns.name'),
      render: (r) => (
        <button type="button" title={r.remark || undefined} className="rt-name-button" onClick={() => onOpen(r.id)}>
          <RuleName rule={r} />
        </button>
      ),
    },
    {
      key: 'listenPort', header: t('columns.listenPort'),
      render: (r) => <RuleAddress rule={r} groups={groups} nodes={nodes} onCopy={onCopy} />,
    },
    { key: 'hops', header: t('console:path'), render: (r) => <RulePath rule={r} groups={groups} nodes={nodes} /> },
    { key: 'traffic', header: t('columns.traffic'), render: (r) => <RuleTraffic rule={r} /> },
    { key: 'state', header: t('columns.state'), render: (r) => (
      <div className="rt-rule-state"><RuleState rule={r} /><RuleSpeed rule={r} /></div>
    ) },
    {
      key: 'actions', header: t('drawer.actions'),
      render: (r) => {
        const editable = canSelect(r);
        const draft = editable && reuse?.get(r.id);
        return <span className="rt-row-actions">
          {draft && onReuse && <button type="button" className="rt-reuse" title={t('console:reuseHelp')}
            onClick={() => onReuse(draft)}>{t('console:reuse')}</button>}
          {editable && <button type="button" aria-label={t('actions.edit')} title={t('actions.edit')}
            className="rv-icon-btn" onClick={() => onEdit(r)}><Pencil aria-hidden /></button>}
          <button type="button" aria-label={t('actions.viewDetail')} title={t('actions.viewDetail')}
            className="rv-icon-btn" onClick={() => onOpen(r.id)}><ChevronRight aria-hidden /></button>
        </span>;
      },
    },
  ];
  const narrowed = Boolean(protocol || state);
  if (!rows.length && !loading && !search && !error && !narrowed && pagination.page === 1 && pagination.total === 0) {
    return (
      <section className="rv-card rv-empty rt-first">
        <span className="rt-icon"><Waypoints size={24} aria-hidden /></span>
        <h2 className="font-semibold text-foreground">{t('list.empty')}</h2>
        <p>{t('list.intro')}</p>
        {onCreate && <button type="button" className="rv-btn" onClick={onCreate}>{t('list.first')}</button>}
      </section>
    );
  }
  return (
    <section className="rv-card rt-list" aria-label={t('title')}>
      <div className="rv-card-head rt-toolbar">
        <label className="rv-input-icon">
          <Search aria-hidden />
          <input className="rv-field" type="search" value={search} placeholder={t('list.search')}
            aria-label={t('list.search')} onChange={(e) => onSearch(e.target.value)} />
        </label>
        <button type="button" className="rv-btn" disabled={!selectable.length || Boolean(error)}
          onClick={togglePage}><CheckSquare aria-hidden />{t(allSelected ? 'list.deselect' : 'list.select')}</button>
        <button type="button" className="rv-btn" aria-controls={filterId} aria-expanded={showFilters}
          onClick={() => setShowFilters(!showFilters)}>
          <ListFilter aria-hidden />{t('list.filter')}
        </button>
        <div className="rt-filter" id={filterId} hidden={!showFilters} role="group" aria-label={t('list.onPage')}>
          <span><ListFilter size={16} aria-hidden />{t('list.onPage')}</span>
          <select className="rv-field" value={protocol} onChange={(e) => onFilter({ ...filters, protocol: protocols.find(p => p === e.target.value) })}
            aria-label={t('columns.protocol')}>
            <option value="">{t('list.anyProtocol')}</option>
            {protocols.map((p) => <option key={p} value={p}>{t(`protocol.${p}`)}</option>)}
          </select>
          <select className="rv-field" value={state} onChange={(e) => onFilter({ ...filters, lifecycle_state: states.find(s => s === e.target.value) })}
            aria-label={t('columns.state')}>
            <option value="">{t('list.anyState')}</option>
            {states.map((s) => <option key={s} value={s}>{t(`lifecycle.${s}`)}</option>)}
          </select>
        </div>
        {narrowed || search ? (
          <div className="basis-full flex flex-wrap gap-3 items-center text-muted-foreground text-xs" role="status">
            {protocol && <span className="rv-badge">{t('protocol.' + protocol)}</span>}
            {state && <span className="rv-badge">{t('lifecycle.' + state)}</span>}
            {narrowed && t('list.onPageCount', { visible: rows.length, total: pagination.total })}
            <button type="button" className="font-medium text-primary py-1" onClick={reset}>{t('list.clear')}</button>
          </div>
        ) : null}
      </div>
      <DataTable<RouteResponse> columns={columns} data={rows} rowKey={(r) => r.id} {...pagination}
        loading={loading} selectedKeys={selection} onSelectionChange={select} isRowSelectable={canSelect}
        error={error ? <>{error} <button className="rv-btn" onClick={retry}>{t('drawer.retry')}</button></> : undefined}
        empty={<><Waypoints size={28} aria-hidden />{t(narrowed ? 'list.noPageMatch' : search ? 'portal.search.empty' : 'list.empty')}</>} />
    </section>
  );
}
