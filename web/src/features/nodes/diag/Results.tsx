import { ArrowRight, Gauge } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { ReachabilityProbeResultDto } from './api';
import { diagErrorKey, shortId, type ProgressState, type RttMatrixRow } from './events';

/** Segment hop chain: ordered capsules with per-hop latency/loss. */
export function SegmentChain({
  segments,
  completed,
  member = false,
}: {
  member?: boolean;
  segments: ProgressState['segments'];
  completed: boolean;
}) {
  const { t } = useTranslation('diag');
  if (segments.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        {completed ? t('live.segmentsUnavailable') : t('empty.noSegments')}
      </p>
    );
  }
  return (
    <ol className="space-y-2">
      {segments.map((seg, index) => (
        <li
          key={seg.hop_index}
          className="rv-enter flex flex-wrap items-center gap-3 rounded-xl bg-background p-3 text-xs"
        >
          {member ? <span>{t('results.step', { n: index + 1 })}</span> : <>
            <span className="font-mono">{shortId(seg.from_node_id)}</span>
            <ArrowRight aria-hidden size={15} className="text-primary" />
            <span>{seg.to_label}</span>
          </>}
          <span className={seg.reachable ? 'ml-auto font-medium text-accent' : 'ml-auto font-medium text-danger'}>
            {seg.reachable ? `${seg.latency_ms.toFixed(1)} ms` : t('results.unreachable')}
          </span>
          {seg.dns_ms != null && (
            <span className="text-muted-foreground">{t('results.dns', { ms: Number(seg.dns_ms.toFixed(3)) })}</span>
          )}
          {seg.handshake_rtt_ms != null && (
            <span className="text-muted-foreground">{t('results.handshake', { ms: seg.handshake_rtt_ms })}</span>
          )}
          <span className="text-muted-foreground">{t('loss', { rate: seg.packet_loss_pct.toFixed(1) })}</span>
        </li>
      ))}
    </ol>
  );
}


/** Accumulated RTT matrix (local state across events/tasks). */
export function RttMatrix({ rows, available = true }: { rows: readonly RttMatrixRow[]; available?: boolean }) {
  const { t } = useTranslation('diag');
  return (
    <div className="rv-card rv-enter overflow-hidden">
      <div className="rv-card-head"><h2>{t('matrix.segments')}</h2></div>
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">{available ? t('empty.noResult') : t('live.segmentsUnavailable')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="rv-table">
            <thead>
              <tr className="border-b border-border bg-surface text-left text-xs text-muted-foreground">
                <th className="px-3 py-2">{t('results.hopIndex')}</th>
                <th className="px-3 py-2">{t('results.from')}</th>
                <th className="px-3 py-2">{t('results.to')}</th>
                <th className="px-3 py-2">{t('results.latencyMs')}</th>
                <th className="px-3 py-2">{t('results.lossPct')}</th>
                <th className="px-3 py-2">{t('results.reachable')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.key} className="border-b border-border/60 last:border-b-0">
                  <td className="px-3 py-2">{row.hopIndex}</td>
                  <td className="px-3 py-2 font-mono text-xs">{shortId(row.fromNodeId)}</td>
                  <td className="px-3 py-2">{row.toLabel}</td>
                  <td className="px-3 py-2">
                    {row.latencyMs.toFixed(1)}
                    {row.dnsMs != null && (
                      <span className="block text-xs text-muted-foreground">{t('results.dns', { ms: Number(row.dnsMs.toFixed(3)) })}</span>
                    )}
                    {row.handshakeRttMs != null && (
                      <span className="block text-xs text-muted-foreground">{t('results.handshake', { ms: row.handshakeRttMs })}</span>
                    )}
                  </td>
                  <td className="px-3 py-2">{row.lossPct.toFixed(1)}</td>
                  <td className="px-3 py-2">
                    {row.reachable ? t('results.reachable') : t('results.unreachable')}
                    {row.errorMessage ? (
                      <span className="block text-xs text-danger">{row.errorMessage}</span>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function ThroughputGauge({ progress }: { progress: ProgressState | null }) {
  const { t, i18n } = useTranslation('diag');
  return (
    <div className="rounded-xl bg-primary/5 p-6 text-center">
      <Gauge aria-hidden className="mx-auto mb-3 text-primary" size={32} />
      <p className="text-xs uppercase tracking-wide text-muted-foreground">
        {t('results.throughputMbps')}
      </p>
      <p id="diag-speed" className="mt-1 text-3xl font-semibold tabular-nums">
        {(progress?.stage === 'completed' || progress?.stage === 'running') && progress.throughputMbps > 0
          ? progress.throughputMbps < 0.1 ? '< 0.1' : progress.throughputMbps.toFixed(1)
          : '—'}
      </p>
      {progress?.bytes != null && <p className="text-sm tabular-nums" data-throughput-bytes>
        {t('throughput.volume', { bytes: progress.bytes.toLocaleString(i18n.language) })}
      </p>}
      {progress?.packets && <div className="space-y-1 text-xs tabular-nums" data-throughput-packets>
        <p>{t('throughput.packets', { sent: progress.packets.sent, received: progress.packets.received })}</p>
        <p>{t('throughput.quality', { loss: progress.packets.loss.toFixed(2), jitter: progress.packets.jitter.toFixed(2) })}</p>
      </div>}
      {progress?.stage === 'completed' && <p className="mt-2 text-xs text-muted-foreground">{t('throughput.confirmed')}</p>}
      {progress?.stage ? (
        <p className="mt-1 text-sm text-muted-foreground">{t(`stage.${progress.stage}`)}</p>
      ) : null}
    </div>
  );
}

export function ProgressError({ progress, member = false }: { progress: ProgressState | null; member?: boolean }) {
  const { t } = useTranslation('diag');
  if (!progress?.error) return null;
  const { code, message } = progress.error;
  const known = code !== '' && diagErrorKey(code) !== 'errors.generic';
  const help = code === 'diag_upgrade_required' ? 'throughput.upgrade'
    : code === 'diag_busy' || message.includes('per-principal cooldown active') ? 'throughput.busy'
    : code === 'diag_failed' && message.includes('signed route') ? 'throughput.stale'
    : code === 'diag_failed' && message.includes('measurement') ? 'throughput.incomplete'
    : null;
  if (help) return <p role="alert" className="rounded-xl bg-warning/10 px-3 py-2 text-sm">{t(help)}</p>;
  return (
    <p role="alert" className="rounded-xl bg-danger/10 px-3 py-2 text-sm text-danger">
      {known ? t(diagErrorKey(code)) : (!member && message) || t('errors.generic')}
      {!member && known && message ? <span className="block text-xs opacity-80">{message}</span> : null}
    </p>
  );
}

export function ReachabilityCard({ result }: { result: ReachabilityProbeResultDto | null }) {
  const { t } = useTranslation('diag');
  if (!result) {
    return <p className="text-sm text-muted-foreground">{t('empty.noResult')}</p>;
  }
  return (
    <div className="space-y-3 rounded-xl bg-background p-5">
      <p className={`text-xl font-semibold ${result.reachable ? 'text-accent' : 'text-danger'}`}>
        {result.reachable ? t('results.reachable') : t('results.unreachable')} ·{' '}
        {result.latency_ms.toFixed(1)} ms
      </p>
      {result.dns_ms != null && (
        <p className="text-muted-foreground">{t('results.dns', { ms: result.dns_ms })}</p>
      )}
      {result.resolved_ip ? (
        <p className="text-muted-foreground">
          {t('results.resolvedIp')}: <span className="font-mono">{result.resolved_ip}</span>
        </p>
      ) : null}
      {result.error_message ? (
        <p role="alert" className="text-danger">
          {result.error_message}
        </p>
      ) : null}
    </div>
  );
}
