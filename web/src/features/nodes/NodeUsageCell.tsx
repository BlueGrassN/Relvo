import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { billingWindow, formatBytes, fuseProgress, summarizeRollups } from './billing';
import { listNodeRollups, type NodeResponse } from './api';

/**
 * Monthly fuse cell: counted NIC quota bytes (landed rollups, summed
 * over the node's reset-day/timezone window) vs the monthly limit,
 * with raw wire (RX+TX) shown alongside. Color/bar only — exceeding
 * the limit never renders a lock; the configured over-limit action
 * label carries the consequence. Rollups are operator-only
 * server-side, so failures degrade to the limit text.
 */
export function NodeUsageCell({ node }: { node: NodeResponse }) {
  const { t } = useTranslation('nodes');
  const window = useMemo(
    () => billingWindow(node.billing_reset_day, node.billing_timezone),
    [node.billing_reset_day, node.billing_timezone],
  );

  const query = useQuery({
    queryKey: ['nodes', node.id, 'rollups', window.from.toISOString(), window.to.toISOString()],
    queryFn: () =>
      listNodeRollups(node.id, {
        bucket_type: 'day',
        from: window.from.toISOString(),
        to: window.to.toISOString(),
        page: 1,
        per_page: 100,
      }),
    enabled: (node.monthly_traffic_limit_bytes ?? 0) > 0,
    retry: false,
    staleTime: 60_000,
  });

  const limit = node.monthly_traffic_limit_bytes ?? null;
  if (limit === null) {
    return <span className="text-xs text-muted-foreground">{t('billing.unlimited')}</span>;
  }
  if (limit === 0) {
    return <span className="text-xs text-danger">{formatBytes(0)} · {t('billing.exhausted')}</span>;
  }
  if (query.isPending) {
    return <span className="text-xs text-muted-foreground">…</span>;
  }
  if (query.isError || !query.data) {
    return (
      <span className="text-xs text-muted-foreground">
        {t('usage.unavailable')} · {t('usage.ofLimit', { counted: '—', limit: formatBytes(limit) })}
      </span>
    );
  }

  const summary = summarizeRollups(query.data.items, window.from, window.to);
  const fuse = fuseProgress(summary.countedBytes, limit);
  const percentText =
    fuse.percent === null ? '' : t('usage.percent', { percent: Math.round(fuse.percent) });
  const barClass = fuse.overLimit
    ? 'bg-danger'
    : fuse.percent !== null && fuse.percent >= 80
      ? 'bg-warning'
      : 'bg-primary';

  return (
    <div className="min-w-32 max-w-64 space-y-1.5">
      <div
        className="h-1.5 overflow-hidden rounded-full bg-surface-elevated"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(fuse.barPercent)}
        aria-label={t('billing.progress')}
      >
        <div className={`h-full rounded-full transition-[width] duration-500 ${barClass}`} style={{ width: `${fuse.barPercent}%` }} />
      </div>
      <p className="text-xs text-foreground">
        {t('usage.ofLimit', {
          counted: formatBytes(summary.countedBytes),
          limit: formatBytes(limit),
        })}
        {percentText ? ` · ${percentText}` : ''}
      </p>
      <details className="text-xs text-muted-foreground">
        <summary>{t(`overLimit.${node.over_limit_action}`)}</summary>
        <p>{t('billing.wire')} · {formatBytes(summary.wireBytes)}</p>
        <p>{t('billing.counted')} · {formatBytes(summary.countedBytes)}</p>
      </details>
    </div>
  );
}
