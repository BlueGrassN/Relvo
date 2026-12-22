import { useQuery } from '@tanstack/react-query';
import { ChevronDown, ChevronLeft, ChevronRight, EthernetPort, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { isApiClientError } from '../../api/client';
import { Panel, usePanel } from '../../components/shared/Panel';
import type { NodeGroupResponse } from './api';
import { countPorts, lookupPort, protocols, readGroupPorts, type GroupPorts, type Protocol } from './groupPorts';

const categories = ['available', 'automatic', 'pool', 'reserved', 'occupied'] as const;
const pageSize = 12;

function PortRanges({ kind, data }: { kind: typeof categories[number]; data: GroupPorts }) {
  const { t } = useTranslation('nodes');
  const [page, setPage] = useState(0);
  const ranges = data[kind];
  const count = countPorts(ranges);
  const pages = Math.ceil(ranges.length / pageSize);
  const eligible = kind === 'available' || kind === 'automatic';
  const label = <><span className="flex-1">{t('ports.' + kind)}</span>
    <strong className="tabular-nums">{count}</strong></>;
  return <section data-port-kind={kind} className="pb-2">
    {ranges.length === 0 ? <div className="net-section flex min-h-10 items-center gap-2 pr-6 text-muted-foreground">{label}</div> :
      <details open={eligible} className="net-section">
        <summary className="flex items-center gap-2 font-medium">{label}<ChevronDown size={16} aria-hidden /></summary>
        {eligible && <div aria-hidden className="mb-3 mt-1 h-1.5 overflow-hidden rounded-full bg-border">
          <div className={kind === 'available' ? 'h-full bg-primary' : 'h-full bg-accent'}
            style={{ width: (100 * count / countPorts(data.pool)) + '%' }} />
        </div>}
        <ul className="flex flex-wrap gap-1.5 pb-1 font-mono text-xs">
          {ranges.slice(page * pageSize, (page + 1) * pageSize).map(({ start, end }) =>
            <li key={start} className="rounded-md bg-background px-2 py-1">
              <bdi>{start}{start !== end && '–' + end}</bdi>
            </li>)}
        </ul>
        {pages > 1 && <div className="flex items-center justify-end gap-2 text-xs">
          <button type="button" className="rv-icon-btn" disabled={page === 0} aria-label={t('common:table.previousPage')}
            onClick={() => setPage(page - 1)}><ChevronLeft aria-hidden /></button>
          <span aria-live="polite">{page + 1} / {pages}</span>
          <button type="button" className="rv-icon-btn" disabled={page + 1 >= pages} aria-label={t('common:table.nextPage')}
            onClick={() => setPage(page + 1)}><ChevronRight aria-hidden /></button>
        </div>}
      </details>}
  </section>;
}

function Inventory({ data, updatedAt }: { data: GroupPorts; updatedAt: number }) {
  const { t, i18n } = useTranslation('nodes');
  const [input, setInput] = useState('');
  const { members, maintenance, offline } = data;
  if (!members) return <p className="net-note" role="status">{t('ports.emptyGroup')}</p>;
  return <div className="space-y-3">
    <div className="net-note space-y-1" role="status">
      <p className="font-medium text-foreground">{t('ports.members', { members, maintenance, offline })}</p>
      {members === maintenance + offline && <p className="text-warning">{t('ports.noService')}</p>}
      <p>{t('ports.snapshot', { ip: data.listen_ip, time: new Date(updatedAt).toLocaleTimeString(i18n.language) })}</p>
    </div>
    {data.pool.length === 0 ? <p role="status">{t('ports.emptyPool')}</p> : <>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-3 font-medium" htmlFor="group-port-number">
          {t('ports.check')}
          <input id="group-port-number" className="rv-field max-w-32" inputMode="numeric"
            placeholder="1–65535" value={input} onChange={e => setInput(e.target.value)} />
        </label>
        <output htmlFor="group-port-number" className="text-sm font-medium">
          {input && t('ports.lookup.' + lookupPort(data, input.trim()))}
        </output>
      </div>
      {data.available.length === 0 && <p role="status" className="text-warning">{t('ports.full')}</p>}
      <div>{categories.map(kind => <PortRanges key={kind} kind={kind} data={data} />)}</div>
      <p className="text-xs text-muted-foreground">{t('ports.explanation')}</p>
    </>}
  </div>;
}

export function GroupPortsPanel({ group, onClose }: { group: NodeGroupResponse; onClose: () => void }) {
  const panel = usePanel(onClose);
  const { t } = useTranslation('nodes');
  const [protocol, setProtocol] = useState<Protocol>('tcp');
  const [listenIp, setListenIp] = useState('0.0.0.0');
  const [draft, setDraft] = useState(listenIp);
  const address = draft.trim() || '0.0.0.0';
  const edited = address !== listenIp;
  const result = useQuery({
    queryKey: ['node-group-ports', group.id, protocol, listenIp],
    queryFn: ({ signal }) => readGroupPorts(group.id, protocol, listenIp, signal),
    enabled: !edited, retry: false, gcTime: 0,
  });
  const status = isApiClientError(result.error) ? result.error.status : null;
  const loading = result.isPending || result.isFetching;
  return <Panel panel={panel} title={t('ports.title')} subtitle={group.name} icon={EthernetPort}>
    <div className="rv-panel-body space-y-4">
      <form className="grid grid-cols-[minmax(0,1fr)_auto] items-end gap-3 sm:grid-cols-[9rem_minmax(0,1fr)_auto]" onSubmit={event => {
        event.preventDefault();
        if (edited) setListenIp(address);
        else if (!loading) void result.refetch();
      }}>
        <label className="col-span-2 grid gap-1.5 font-medium sm:col-span-1">
          {t('ports.protocol')}
          <select id="group-port-protocol" data-initial-focus className="rv-field" value={protocol}
            onChange={e => setProtocol(e.target.value as Protocol)}>
            {protocols.map(value => <option key={value} value={value}>{value === 'tcp_udp' ? 'TCP + UDP' : value.toUpperCase()}</option>)}
          </select>
        </label>
        <label className="grid gap-1.5 font-medium">
          {t('ports.listenIp')}
          <input id="group-port-ip" className="rv-field font-mono" autoComplete="off" spellCheck={false}
            value={draft} placeholder="0.0.0.0" onChange={e => setDraft(e.target.value)} />
        </label>
        <button type="submit" className="rv-btn rv-primary" disabled={!edited && loading}>
          <RefreshCw aria-hidden />{edited ? t('ports.apply') : t('common:actions.refresh')}
        </button>
      </form>
      {edited ? <p role="status">{t('ports.changed')}</p> :
        loading ? <p role="status">{t('ports.loading')}</p> :
        result.isError ? <p role="alert" className="text-danger">
          {t(status === 403 ? 'ports.denied' : status === 400 || status === 422 ? 'ports.invalid' : 'ports.error')}
        </p> : <Inventory data={result.data} updatedAt={result.dataUpdatedAt} />}
    </div>
  </Panel>;
}
