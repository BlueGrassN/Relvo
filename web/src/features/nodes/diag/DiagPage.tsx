import { Activity, Gauge, Radio, Route, Waves } from 'lucide-react';
import { useContext, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useSearchParams } from 'react-router';
import { usePanelEvents } from '../../../app/PanelEvents';
import { useSession } from '../../../features/auth/useSession';
import { NetworkSwitch } from '../NetworkTools';
import { nodeErrorKey } from '../api';
import { applyProbe, applyProgress, startRun, type Probe, type Run } from './run';
import { parseProgressEvent } from './events';
import type { DiagProgressEventDto } from './api';
import { canRunThroughput } from './forms';
import { ReachabilitySection, SegmentSection } from './Forms';
import { ProgressError, ReachabilityCard, RttMatrix, SegmentChain, ThroughputGauge } from './Results';
import { ThroughputSection } from './Throughput';
import { DiagnosticResultContext, type Measurement } from './resultExtension';
import { edgeTransport } from './edges';
import '../network.css';
import './diag.css';

type DiagTab = 'segment' | 'throughput' | 'reachability';
type TaskTab = Exclude<DiagTab, 'reachability'>;

/** Keep the latest task per test type, including events arriving while another tab is open. */
function useDiagnosticRun() {
  const { subscribe } = usePanelEvents();
  const [run, setRun] = useState<Run | null>(null);
  const taskId = run?.progress.taskId;
  const completed = run?.progress.completed;
  const seq = run?.progress.maxSeq;

  useEffect(() => subscribe((event) => {
    if (!taskId || event.type !== 'diag.progress') return;
    const progress = parseProgressEvent(event.data);
    if (progress) setRun((prev) => prev ? applyProgress(prev, progress) : prev);
  }), [taskId, subscribe]);

  useEffect(() => {
    if (!taskId || completed) return;
    const timer = window.setTimeout(() => {
      setRun((prev) => prev?.progress.taskId === taskId && prev.progress.maxSeq === seq ? { ...prev, timedOut: true } : prev);
    }, 90_000);
    return () => window.clearTimeout(timer);
  }, [taskId, completed, seq]);

  const begin = (id: string) => setRun(prev => startRun(id, prev));
  const accept = (response: DiagProgressEventDto) => setRun(prev =>
    applyProgress(prev?.progress.taskId === response.task_id ? prev : startRun(response.task_id, prev), response));
  return { run, begin, accept, clear: () => setRun(null) };
}

export function DiagPage() {
  const { me, capabilities } = useSession();
  const actor = [me?.user_id, me?.tenant_id, me?.role, me?.auth_method, me?.scopes, canRunThroughput(capabilities)];
  return <Diagnostics key={JSON.stringify(actor)} />;
}

function Diagnostics() {
  const Extension = useContext(DiagnosticResultContext);
  const { t } = useTranslation('diag');
  const [searchParams] = useSearchParams();
  const { me, capabilities } = useSession();
  const { subscribe, connected } = usePanelEvents();
  const operator = me?.role === 'super_admin';
  const canThroughput = operator && me.scopes.includes('speedtest:run') && canRunThroughput(capabilities);
  const { state } = useLocation();
  const [selection, setSelection] = useState<DiagTab>(operator && state?.probingNodeId ? 'reachability' : 'segment');
  const tab = selection === 'throughput' && !canThroughput ? 'segment' : selection;
  const segment = useDiagnosticRun();
  const throughput = useDiagnosticRun();
  const [measurement, setMeasurement] = useState<Measurement & { pending: boolean } | null>(null);
  const [probe, setProbe] = useState<Probe | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const latest = useRef<Partial<Record<DiagTab, string>>>({});
  const run = tab === 'segment' ? segment.run : tab === 'throughput' ? throughput.run : null;
  const progress = run?.progress ?? null;
  const measured = measurement?.edge.observed && progress?.stage === 'completed' && tab === 'throughput'
    ? measurement.edge.observed(progress.segments) : undefined;
  const missingPath = tab === 'throughput' && !!measurement?.edge.observed && progress?.stage === 'completed' && !measured;
  const result = measurement && measured ? { ...measurement, edge: { ...measurement.edge, ...measured } } : measurement;
  const hasResult = tab === 'reachability' ? !!probe : !!progress;

  useEffect(() => subscribe((event) => {
    if (event.type === 'resync.required') setNotice('live.resync');
    if (event.type === 'reachability.result') {
      setProbe((current) => current ? applyProbe(current, event.data) : current);
    }
  }), [subscribe]);

  const onStart = (id: string) => {
    latest.current[tab] = id;
    setNotice(null);
  };
  const onError = (error: unknown, id: string) => {
    if (latest.current[tab] === id) setNotice(nodeErrorKey(error));
  };
  const onSubmitTask = (type: TaskTab) => (id: string, response: DiagProgressEventDto) => {
    if (latest.current[type] !== id) return;
    setNotice(null);
    (type === 'segment' ? segment : throughput).accept(response);
  };

  return (
    <div className="rv-page">
      <header className="rv-page-head">
        <div>
          <h1 className="rv-title">{t('title')}</h1>
          {operator && <Link to="/dashboard#node-latency" state={{ viewMode: 'admin' }} className="text-sm text-primary">{t('matrix.links')}</Link>}
        </div>
        {typeof EventSource !== 'undefined' && (
          <span className="rv-badge net-status" role="status" data-status={connected ? 'online' : 'drain'}>
            {connected ? t('live.connected') : t('live.connecting')}
          </span>
        )}
      </header>
      {notice && <p role="alert" className="rounded-xl bg-warning/10 p-3 text-warning">{t(notice)}</p>}
      <div key={tab} className="net-diag rv-enter">
        <section className="rv-card">
          <div className="rv-card-head">
            <NetworkSwitch<DiagTab> label={t('title')} current={tab} onChange={setSelection} options={[
              { value: 'segment', label: t('tabs.segment'), icon: Route },
              ...(canThroughput ? [{ value: 'throughput' as const, label: t('tabs.throughput'), icon: Gauge }] : []),
              ...(operator ? [{ value: 'reachability' as const, label: t('tabs.reachability'), icon: Radio }] : []),
            ]} />
          </div>
          <div className="net-params">
            {tab === 'segment' && (
              <SegmentSection key={searchParams.get('rule_id')} ruleIdParam={searchParams.get('rule_id') ?? ''}
                onReset={() => {
                  delete latest.current.segment;
                  segment.clear();
                  setNotice(null);
                }}
                onSubmitTask={onSubmitTask('segment')} onStart={id => { onStart(id); segment.begin(id); }}
                onError={(error,id) => { if (latest.current.segment === id) segment.clear(); onError(error,id); }} />
            )}
            {tab === 'throughput' && canThroughput && (
              <ThroughputSection pending={Boolean(measurement?.pending || (progress && !progress.completed && !run?.timedOut))}
                onStart={test => {
                  const id = test.parameters.task_id;
                  onStart(id);
                  throughput.begin(id);
                  setMeasurement({ ...test, pending: true });
                }}
                onSubmitTask={(id, response) => {
                  if (latest.current.throughput !== id) return;
                  setMeasurement(previous => previous && { ...previous, pending: false });
                  onSubmitTask('throughput')(id, response);
                }}
                onError={(error, id) => {
                  if (latest.current.throughput !== id) return;
                  setMeasurement(null);
                  throughput.clear();
                  if (error) onError(error, id);
                }} />
            )}
            {tab === 'reachability' && (
              <ReachabilitySection onStart={onStart} onError={onError} onSubmitProbe={(id, response) => {
                if (latest.current.reachability !== id) return;
                if (response?.probe_id !== id) return setNotice('errors.generic');
                setProbe(applyProbe({ id, result: null }, response));
                setNotice(null);
              }} />
            )}
          </div>
        </section>
        <section className="rv-card overflow-hidden">
          <div className="rv-card-head">
            <h2 className="flex items-center gap-2"><Activity size={18} aria-hidden />{t('resultTitle')}</h2>
            {progress?.stage && <span role="status" className="rv-badge">{t(`stage.${progress.stage}`)}</span>}
          </div>
          {!hasResult ? (
            <div className="rv-empty net-wait">
              <span className="net-symbol net-empty"><Waves aria-hidden /></span>
              <h3 className="font-semibold text-foreground">{t('live.idle')}</h3>
              <p>{t(`hint.${tab}`)}</p>
            </div>
          ) : (
            <div className="rv-enter space-y-4 p-5" aria-live="polite">
              {run?.timedOut && !progress?.completed && <p role="alert" className="text-danger">{t('live.timeout')}</p>}
              <ProgressError progress={progress} member={!operator} />
              {progress && progress.maxSeq < 0 && !run?.timedOut && <p role="status">{t('live.waiting')}</p>}
              {tab === 'throughput' && measurement && (
                <div className="net-test-result">
                  <strong>{t(measurement.edge.path ? 'throughput.whole' : 'throughput.edge')}</strong>
                  <span>{measurement.edge.path ? measured?.endpoint ?? measurement.edge.endpoint : measurement.edge.source.name + ' → ' + measurement.edge.target.name}</span>
                  <span className="rv-badge">{edgeTransport(measurement.edge)}</span>
                </div>
              )}
              {missingPath && <p role="alert" className="text-danger">{t('throughput.incomplete')}</p>}
              {tab === 'throughput' && !progress?.error && !missingPath && <ThroughputGauge progress={progress} />}
              {tab === 'reachability' && <ReachabilityCard result={probe?.result ?? null} />}
              {progress && progress.maxSeq >= 0 && (tab === 'segment' || (!measurement?.edge.path && progress.segments.length > 0)) && (
                <SegmentChain member={!operator} segments={progress.segments} completed={progress.completed} />
              )}
            </div>
          )}
        </section>
      </div>
      {Extension && canThroughput && <div hidden={tab !== 'throughput'}>
        <Extension measurement={measurement?.pending || missingPath ? null : result} progress={throughput.run?.progress ?? null} />
      </div>}
      {operator && tab === 'segment' && run && run.matrix.length > 0 && (
        <details className="net-matrix">
          <summary>{t('matrix.segments')}</summary>
          <RttMatrix rows={run.matrix} />
        </details>
      )}
    </div>
  );
}
