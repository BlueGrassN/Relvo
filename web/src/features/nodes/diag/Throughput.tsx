import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Gauge, LoaderCircle, Play, RefreshCw, Route } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useRoutePathOptions } from '../../../app/plugins';
import { usePanelEvents } from '../../../app/PanelEvents';
import { canOpenPage } from '../../../app/pageAccess';
import { FormField } from '../../../components/shared/FormField';
import { useSession, type SessionContextValue } from '../../auth/useSession';
import { diagApi, type DiagProgressEventDto } from './api';
import type { Measurement } from './resultExtension';
import { edgeTransport, loadEdges } from './edges';
import { newId } from './Forms';

function useEdges(me: SessionContextValue['me'], whole: boolean) {
  const { subscribe } = usePanelEvents();
  const { maxHops, pathEditor } = useRoutePathOptions();
  const workspace = me?.tenant_id ?? '';
  const query = useQuery({
    queryKey: ['routes', 'measurement', workspace, me?.user_id, maxHops, whole],
    queryFn: ({ signal }) => loadEdges(workspace, signal, maxHops, whole, pathEditor?.hop?.measurementOptions),
    enabled: Boolean(workspace && me?.user_id),
    gcTime: 0, retry: false, refetchInterval: 30_000,
  });
  const { refetch } = query;
  useEffect(() => {
    let timer: number | undefined;
    const unsubscribe = subscribe(({ type }) => {
      if (type === 'route.status' || type === 'route.changed' || type === 'route_reactivated'
          || type.startsWith('node_quota_') || type === 'quota_exceeded') {
        if (timer !== undefined) return;
        timer = window.setTimeout(() => { timer = undefined; void refetch(); }, 250);
      }
    });
    return () => { unsubscribe(); window.clearTimeout(timer); };
  }, [subscribe, refetch]);
  return query;
}

interface Props {
  onStart: (measurement: Measurement) => void;
  onSubmitTask: (taskId: string, response: DiagProgressEventDto) => void;
  onError: (error: unknown, id: string) => void;
  pending: boolean;
}

export function ThroughputSection({ onStart, onSubmitTask, onError, pending }: Props) {
  const { t } = useTranslation('diag');
  const { me } = useSession();
  const [whole, setWhole] = useState(false);
  const query = useEdges(me, whole);
  const edges = query.isSuccess ? query.data : [];
  const [source, chooseSource] = useState('');
  const [target, chooseTarget] = useState('');
  const [path, choosePath] = useState('');
  const [seconds, setSeconds] = useState('15');
  const [protocol, setProtocol] = useState<'tcp' | 'udp'>('tcp');
  const [streams, setStreams] = useState('1');
  const [maxBytes, setMaxBytes] = useState('67108864');
  const [bandwidth, setBandwidth] = useState('');
  const valid = (text: string, min: number, max: number) => /^\d+$/.test(text) && Number(text) >= min && Number(text) <= max;
  const validLimits = valid(maxBytes, 1024, 268435456) && (!bandwidth || valid(bandwidth, 8192, 10000000000));
  const [stale, setStale] = useState(false);
  const sources = new Map(edges.map(e => [e.source.id, e.source.name]));
  const from = source || (sources.size === 1 ? edges[0].source.id : '');
  const outgoing = edges.filter(e => e.source.id === from);
  const targets = new Map(outgoing.map(e => [e.target.id, e.target.name]));
  const to = target || (targets.size === 1 ? outgoing[0].target.id : '');
  const paths = outgoing.filter(e => e.target.id === to);
  const selected = path ? paths.find(e => e.key === path) : paths[0];
  // A refreshed inventory may leave one alternative to an explicitly
  // chosen path. Keep the picker until the operator confirms that edge.
  const lostPath = path !== '' && !selected && paths.length > 0;
  const reset = (from: string, to = '') => {
    chooseSource(from);
    chooseTarget(to);
    choosePath('');
    setStale(false);
  };
  const blockedUdp = protocol === 'udp' && selected?.via;
  const submit = async () => {
    if (!selected || blockedUdp || pending || query.isFetching || !validLimits) return;
    const edge = selected;
    const id = newId();
    const parameters = {
      task_id: id, duration_secs: Number(seconds), protocol, streams: protocol === 'udp' ? 1 : Number(streams),
      max_bytes: Number(maxBytes), ...(bandwidth ? { bandwidth_bps: Number(bandwidth) } : {}),
    };
    onStart({ edge, parameters });
    try {
      const fresh = await query.refetch({ throwOnError: true });
      if (!fresh.data?.some(e => e.key === edge.key && e.path?.ruleId === edge.path?.ruleId)) {
        chooseSource(edge.source.id);
        chooseTarget(edge.target.id);
        choosePath(edge.key);
        setStale(true);
        onError(null, id);
        return;
      }
      const receipt = edge.path
        ? await diagApi.triggerPathThroughput(edge.source.id, { ...parameters, rule_id: edge.path.ruleId })
        : await diagApi.triggerThroughput(edge.source.id, {
          ...parameters, target_node_id: edge.target.id, scheme: edge.scheme, endpoint: edge.endpoint,
          via_endpoint: '', server_name: '', pinned_spki_sha256: '',
        });
      onSubmitTask(id, receipt);
    } catch (error) {
      onError(error, id);
    }
  };
  return <div className="net-test">
    <FormField id="diag-mode" label={t('throughput.scope')}>
      <select id="diag-mode" className="rv-field" value={whole ? 'path' : 'edge'} disabled={pending}
        onChange={e => { setWhole(e.currentTarget.value === 'path'); reset(''); }}>
        <option value="edge">{t('throughput.edge')}</option>
        <option value="path">{t('throughput.whole')}</option>
      </select>
    </FormField>
    <div className="net-test-intro">
      <p>{t(whole ? 'throughput.fullPath' : 'throughput.available')}</p>
      <button type="button" className="rv-btn" id="diag-refresh" disabled={query.isFetching || pending}
        onClick={() => void query.refetch()}>
        <RefreshCw aria-hidden size={14} className={query.isFetching ? 'animate-spin' : ''} />
        {t('throughput.refresh')}
      </button>
    </div>
    {(stale || lostPath) && <p role="alert" className="text-warning">{t('throughput.stale')}</p>}
    {query.isError ? <p role="alert" className="net-note">{t('throughput.loadError')}</p>
      : query.isPending ? <p role="status" className="net-note">{t('throughput.loading')}</p>
      : !edges.length ? <div className="net-test-empty" id="diag-no-path">
        <Route size={22} aria-hidden />
        <strong>{t('throughput.noPath')}</strong>
        {canOpenPage('/routes', me, []) && <>
          <p>{t('throughput.prepare')}</p>
          <Link to="/routes" className="rv-btn">{t('throughput.rules')}<ArrowRight aria-hidden size={14} /></Link>
        </>}
      </div> : <form className="net-diag-form" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <FormField id="diag-throughput-prober" label={t('fields.probingNode')}>
          <select className="rv-field" id="diag-throughput-prober" disabled={pending}
            value={sources.has(from) ? from : ''} onChange={e => reset(e.target.value)}>
            <option value="" disabled>{t('throughput.sender')}</option>
            {[...sources].map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
        </FormField>
        <FormField id="diag-node" label={t(outgoing.some(e => e.observed) ? 'throughput.destination' : 'fields.node')}>
          <select className="rv-field" id="diag-node" disabled={pending || !targets.size}
            value={targets.has(to) ? to : ''} onChange={e => reset(from, e.target.value)}>
            <option value="" disabled>{t('throughput.receiver')}</option>
            {[...targets].map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
        </FormField>
        {(paths.length > 1 || lostPath) && <div className="net-test-wide">
          <FormField id="diag-path" label={t('throughput.path')}>
            <select className="rv-field" id="diag-path" disabled={pending}
              value={selected?.key ?? ''} onChange={e => { choosePath(e.target.value); setStale(false); }}>
              <option value="" disabled>{t('throughput.selectPath')}</option>
              {paths.map(e => <option value={e.key} key={e.key}>{edgeTransport(e)} · {e.endpoint}</option>)}
            </select>
          </FormField>
        </div>}
        {selected && <div key={selected.key} className="net-test-edge net-test-wide rv-enter" aria-live="polite">
          <span className="rv-badge">{edgeTransport(selected)}</span>
          {selected.path && <span>{t('throughput.signed', { id: selected.path.ruleId })}</span>}
          <output id="diag-endpoint" className="font-mono" aria-label={t('fields.endpoint')}>{selected.endpoint}</output>
        </div>}
        <div className="net-test-wide">
          <FormField id="diag-duration" label={t('fields.durationSecs')}>
            <select className="rv-field" id="diag-duration" disabled={pending} value={seconds}
              onChange={e => setSeconds(e.target.value)}>
              {Array.from({ length: 15 }, (_, i) => <option key={i} value={i+1}>{t('throughput.seconds', { count: i+1 })}</option>)}
            </select>
          </FormField>
        </div>
        <FormField id="diag-protocol" label={t('throughput.protocol')}>
          <select className="rv-field" id="diag-protocol" disabled={pending} value={protocol}
            onChange={e => setProtocol(e.currentTarget.value === 'udp' ? 'udp' : 'tcp')}>
            <option value="tcp">TCP</option>
            <option value="udp" disabled={selected?.via}>UDP</option>
          </select>
        </FormField>
        <FormField id="diag-streams" label={t('throughput.streams')}>
          <select className="rv-field" id="diag-streams" disabled={pending || protocol === 'udp'}
            value={protocol === 'udp' ? '1' : streams} onChange={e => setStreams(e.currentTarget.value)}>
            {Array.from({ length: 8 }, (_, i) => <option key={i} value={i + 1}>{i + 1}</option>)}
          </select>
        </FormField>
        <FormField id="diag-max-bytes" label={t('throughput.limit')}>
          <input id="diag-max-bytes" className="rv-field" disabled={pending} required inputMode="numeric"
            value={maxBytes} onChange={e => setMaxBytes(e.currentTarget.value)} />
        </FormField>
        <FormField id="diag-bandwidth" label={t('throughput.rate')}>
          <input id="diag-bandwidth" className="rv-field" disabled={pending} inputMode="numeric"
            value={bandwidth} onChange={e => setBandwidth(e.currentTarget.value)} />
        </FormField>
        {selected?.via && <p className="net-test-wide" role={blockedUdp ? 'alert' : 'note'}>{t('throughput.via')}</p>}
        {!validLimits && <p className="net-test-wide text-danger" role="alert">{t('throughput.limits')}</p>}
        <aside className="net-test-wide net-note"><Gauge size={16} aria-hidden />{t('guard.adminOnlyNote')}</aside>
        <button type="submit" className="rv-btn rv-primary" disabled={pending || query.isFetching || !selected || blockedUdp || !validLimits} aria-busy={pending}>
          {pending ? <LoaderCircle aria-hidden className="animate-spin" /> : <Play aria-hidden />}
          {t(pending ? 'throughput.running' : 'throughput.start')}
        </button>
      </form>}
  </div>;
}
