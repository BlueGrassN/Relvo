import { ArrowRight, Server } from 'lucide-react';
import { Link } from 'react-router';
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { DataTable, type DataTableColumn } from '@/components/shared/DataTable';
import {
  billingWindowStart,
  formatBytes,
  mapBounded,
  meltLevel,
  meltPct,
  type NodeRollupRow,
} from './aggregate';
import {
  ROLLUP_CONCURRENCY,
  dashboardKeys,
  fetchNodeRollups,
  fetchNodesPage,
  type NodeRow,
} from './dashboardApi';

/**
 * Compare monthly usage against each node's `monthly_traffic_limit_bytes`.
 * The billing window uses that node's `billing_reset_day` and `billing_timezone`.
 * The server paginates nodes for `DataTable`. The client sums daily rollups
 * because there is no monthly summary endpoint. Rollups require operator
 * access, so a forbidden fetch leaves the table visible with usage unavailable.
 */
export function NodeMonthlyTable() {
  const { t, i18n } = useTranslation('settings');
  const locale = i18n.language;
  const [page, setPage] = useState(1);
  const [perPage, setPerPage] = useState(20);

  const nodesQuery = useQuery({
    queryKey: [...dashboardKeys.monthly, 'nodes', page, perPage],
    queryFn: () => fetchNodesPage(page, perPage),
    refetchInterval: 30_000,
  });
  const nodes = nodesQuery.data?.items ?? [];

  const usageQuery = useQuery({
    queryKey: [
      ...dashboardKeys.monthly,
      'usage',
      nodes.map((n) => n.id).join(','),
    ],
    enabled: nodes.length > 0,
    refetchInterval: 30_000,
    queryFn: async (): Promise<Map<string, number | null>> => {
      const now = Date.now();
      const entries = await mapBounded(
        nodes,
        ROLLUP_CONCURRENCY,
        async (node): Promise<[string, number | null]> => {
          try {
            const from = billingWindowStart(
              now,
              node.billing_reset_day,
              node.billing_timezone,
            ).toISOString();
            const rows: NodeRollupRow[] = await fetchNodeRollups(node.id, {
              bucketType: 'day',
              from,
              to: new Date(now).toISOString(),
            });
            return [node.id, rows.reduce((sum, r) => sum + r.counted_quota_bytes, 0)];
          } catch {
            return [node.id, null];
          }
        },
      );
      return new Map(entries);
    },
  });
  const usage = usageQuery.data;

  const statusLabel = (status: string): string =>
    t(`dashboard.monthly.status${statusChip(status)}`, { defaultValue: status });
  const directionLabel = (direction: string): string =>
    t(`dashboard.monthly.direction${pascal(direction)}`, { defaultValue: direction });
  const actionLabel = (action: string): string =>
    t(`dashboard.monthly.action${pascal(action)}`, { defaultValue: action });

  const columns = useMemo<readonly DataTableColumn<NodeRow>[]>(
    () => [
      {
        key: 'node',
        header: t('dashboard.monthly.node'),
        render: (row) => <span className="font-medium">{row.name}</span>,
      },
      {
        key: 'status',
        header: t('dashboard.monthly.status'),
        render: (row) => <span className={row.status === 'online' ? 'rv-badge bg-accent/10 text-accent' : 'rv-badge'}>{statusLabel(row.status)}</span>,
      },
      {
        key: 'used',
        header: t('dashboard.monthly.used'),
        render: (row) => {
          const used = usage?.get(row.id);
          const limit = row.monthly_traffic_limit_bytes ?? null;
          const pct = used === null || used === undefined ? null : meltPct(used, limit);
          const level = meltLevel(pct, row.status);
          if (used === undefined) return <span className="text-muted-foreground">…</span>;
          if (used === null) return <span className="text-muted-foreground">—</span>;
          return (
            <div className="min-w-36">
              <div className="flex items-baseline justify-between gap-2">
                <span>{formatBytes(used, locale)}</span>
                {pct !== null ? (
                  <span className="text-xs text-muted-foreground">{pct.toFixed(1)}%</span>
                ) : null}
              </div>
              {pct !== null ? (
                <div
                  className="mt-1 h-1.5 overflow-hidden rounded bg-muted"
                  role="progressbar"
                  aria-label={row.name}
                  aria-valuenow={Math.min(100, Math.round(pct ?? 0))}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    className={
                      level === 'danger'
                        ? 'h-full bg-red-500'
                        : level === 'warn'
                          ? 'h-full bg-amber-500'
                          : 'h-full bg-primary motion-safe:transition-[width]'
                    }
                    style={{ width: `${Math.min(100, pct ?? 0)}%` }}
                  />
                </div>
              ) : null}
            </div>
          );
        },
      },
      {
        key: 'limit',
        header: t('dashboard.monthly.limit'),
        render: (row) => {
          const used = usage?.get(row.id);
          const limit = row.monthly_traffic_limit_bytes ?? null;
          const pct = used === null || used === undefined ? null : meltPct(used, limit);
          const level = meltLevel(pct, row.status);
          return (
            <span className="flex flex-wrap items-center gap-1">
              {limit === null ? t('dashboard.monthly.unlimited') : formatBytes(limit, locale)}
              {level === 'danger' ? (
                <span className="rv-badge bg-danger/10 text-danger">
                  {t('dashboard.monthly.overLimit')} · {actionLabel(row.over_limit_action)}
                </span>
              ) : level === 'warn' ? (
                <span className="rv-badge bg-warning/10 text-warning">
                  {t('dashboard.monthly.over80')} · {actionLabel(row.over_limit_action)}
                </span>
              ) : null}
            </span>
          );
        },
      },
      {
        key: 'reset',
        header: `${t('dashboard.monthly.resetDay')} / ${t('dashboard.monthly.direction')}`,
        render: (row) => (
          <span className="whitespace-nowrap text-xs">
            {row.billing_reset_day} · {row.billing_timezone}
            <br />
            <span className="text-muted-foreground">{directionLabel(row.node_billing_direction)}</span>
          </span>
        ),
      },
      {
        key: 'expires',
        header: t('dashboard.monthly.expiresAt'),
        render: (row) =>
          row.expires_at
            ? new Intl.DateTimeFormat(locale, { dateStyle: 'medium' }).format(
                new Date(row.expires_at),
              )
            : t('dashboard.monthly.neverExpires'),
      },
    ],
    // statusLabel/directionLabel/actionLabel/t/locale/usage close over render scope.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [t, locale, usage],
  );

  if (page === 1 && nodesQuery.isSuccess && nodesQuery.data.total === 0) return null;

  return (
    <section className="rv-card overflow-hidden">
      <header className="rv-card-head">
        <h2 className="flex items-center gap-2"><Server size={17} aria-hidden />{t('dashboard.monthly.title')}</h2>
        <Link className="ov-link" to="/nodes">{t('dashboard.monthly.manage')} <ArrowRight size={15} aria-hidden /></Link>
      </header>
      <DataTable<NodeRow>
        selectable={false}
        columns={columns}
        data={nodes}
        rowKey={(row) => row.id}
        page={nodesQuery.data?.page ?? page}
        perPage={perPage}
        total={nodesQuery.data?.total ?? 0}
        onPageChange={setPage}
        onPerPageChange={(next) => {
          setPerPage(next);
          setPage(1);
        }}
        loading={nodesQuery.isPending}
        error={nodesQuery.isError ? t('dashboard.states.error') : undefined}
        empty={t('dashboard.states.empty')}
      />
    </section>
  );
}

/** `paused_quota` → `PausedQuota`, `online` → `Online` (key-suffix mapping). */
function pascal(snake: string): string {
  return snake
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
}

function statusChip(status: string): string {
  return pascal(status);
}
