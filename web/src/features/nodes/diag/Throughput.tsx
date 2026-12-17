import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Gauge, LoaderCircle, Play, RefreshCw, Route } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { usePanelEvents } from '../../../app/PanelEvents';
import { canOpenPage } from '../../../app/pageAccess';
import { FormField } from '../../../components/shared/FormField';
import { useSession, type SessionContextValue } from '../../auth/useSession';
import { diagApi, type DiagProgressEventDto } from './api';
import { loadEdges, type Edge } from './edges';
import { newId } from './Forms';

function useEdges(me: SessionContextValue['me']) {
  const { subscribe } = usePanelEvents();
  const workspace = me?.tenant_id ?? '';
  const query = useQuery({
    queryKey: ['routes', 'measurement', workspace, me?.user_id],
    queryFn: ({ signal }) => loadEdges(workspace, signal),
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
  onStart: (id: string, edge: Edge) => void;
  onSubmitTask: (taskId: string, response: DiagProgressEventDto) => void;
  onError: (error: unknown, id: string) => void;
  pending: boolean;
}

export function ThroughputSection({ onStart, onSubmitTask, onError, pending }: Props) {
  const { t } = useTranslation('diag');
  const { me } = useSession();
  const query = useEdges(me);
  const edges = query.isSuccess ? query.data : [];
  const [source, chooseSource] = useState('');
  const [target, chooseTarget] = useState('');
  const [path, choosePath] = useState('');
  const [seconds, setSeconds] = useState('10');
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
  const submit = async () => {
    if (!selected || pending || query.isFetching) return;
    const edge = selected;
    const id = newId();
    onStart(id, edge);
    try {
      const fresh = await query.refetch({ throwOnError: true });
      if (!fresh.data?.some(e => e.key === edge.key)) {
        chooseSource(edge.source.id);
        chooseTarget(edge.target.id);
        choosePath(edge.key);
        setStale(true);
        onError(null, id);
        return;
      }
      const receipt = await diagApi.triggerThroughput(edge.source.id, {
        task_id: id, target_node_id: edge.target.id,
        scheme: edge.scheme, endpoint: edge.endpoint,
        duration_secs: Number(seconds), streams: 1,
        via_endpoint: '', server_name: '', pinned_spki_sha256: '',
      });
      onSubmitTask(id, receipt);
    } catch (error) {
      onError(error, id);
    }
  };
  return <div className="net-test">
    <div className="net-test-intro">
      <p>{t('throughput.available')}</p>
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
        <FormField id="diag-node" label={t('fields.node')}>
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
              {paths.map(e => <option value={e.key} key={e.key}>{e.scheme.toUpperCase()} · {e.endpoint}</option>)}
            </select>
          </FormField>
        </div>}
        {selected && <div key={selected.key} className="net-test-edge net-test-wide rv-enter" aria-live="polite">
          <span className="rv-badge">{selected.scheme.toUpperCase()}</span>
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
        <aside className="net-test-wide net-note"><Gauge size={16} aria-hidden />{t('guard.adminOnlyNote')}</aside>
        <button type="submit" className="rv-btn rv-primary" disabled={pending || query.isFetching || !selected} aria-busy={pending}>
          {pending ? <LoaderCircle aria-hidden className="animate-spin" /> : <Play aria-hidden />}
          {t(pending ? 'throughput.running' : 'throughput.start')}
        </button>
      </form>}
  </div>;
}
