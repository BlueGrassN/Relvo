import { Link } from 'react-router';
import { Bell, CircleCheck, TriangleAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { AlertsSectionState } from './aggregate';
import type { NodeRow, RouteRow } from './dashboardApi';

const localReminderPct = 80;

function reachedThreshold(used: number, limit: number, configured?: number | null) {
  if (!Number.isInteger(used) || used <= 0 || !Number.isInteger(limit) || limit <= 0) return false;
  // Only the local reminder uses an exact percentage. Billing truncates a
  // configured threshold to whole bytes before checking for a crossing.
  if (configured == null) return BigInt(used) * 100n >= BigInt(limit) * BigInt(localReminderPct);
  if (!Number.isInteger(configured) || configured < 1 || configured > 100) return false;
  const thresholdBytes = BigInt(limit) * BigInt(configured) / 100n;
  return thresholdBytes > 0n && BigInt(used) >= thresholdBytes;
}

export function AlertSummary({ state, routes, nodes, admin, alertsOnly }: {
  alertsOnly?: boolean;
  admin: boolean;
  state: AlertsSectionState;
  routes: readonly RouteRow[];
  nodes: readonly NodeRow[];
}) {
  const { t } = useTranslation('settings');
  const thresholds = routes.filter(route => route.traffic_alert_pct != null);
  const alerts = [];
  for (const route of routes) {
    const name = route.remark || route.id;
    if (route.lifecycle_state === 'quota_exceeded') {
      alerts.push(`${name} · ${t('dashboard.alerts.quotaExceeded')}`);
      continue;
    }
    const limit = route.traffic_limit_bytes;
    const configured = route.traffic_alert_pct;
    if (limit == null || !reachedThreshold(route.traffic_used_bytes, limit, configured)) continue;
    const key = configured == null ? 'dashboard.alerts.localReminder' : 'dashboard.alerts.reached';
    const used = Math.round(route.traffic_used_bytes / limit * 100);
    alerts.push(t(key, { name, used, threshold: configured ?? localReminderPct }));
  }
  for (const node of nodes) {
    if (node.status === 'paused_quota') alerts.push(`${node.name} · ${t('dashboard.alerts.nodePaused')}`);
  }

  if (alertsOnly && (state !== 'ready' || alerts.length === 0)) return null;
  return (
    <section className="rv-card" aria-live="polite">
      <header className="rv-card-head">
        <h2 className="flex items-center gap-2"><Bell size={17} aria-hidden />{t('dashboard.alerts.title')}</h2>
        {state === 'ready' && <span className="rv-badge">{alerts.length}</span>}
      </header>
      {state === 'error' ? (
        <p className="p-5 text-danger" role="alert">{t('dashboard.states.error')}</p>
      ) : state === 'pending' ? (
        <p className="p-5 text-muted-foreground">{t('dashboard.states.loading')}</p>
      ) : alerts.length === 0 ? (
        <div className="ov-clear">
          <span className="text-accent"><CircleCheck size={16} aria-hidden /></span>
          <span className="text-muted-foreground">{t('dashboard.alerts.none')}</span>
        </div>
      ) : (
        <ul className="max-h-64 divide-y divide-border overflow-auto px-5">
          {alerts.map((alert, i) => (
            <li key={i} className="flex items-center gap-2 py-3 wrap-anywhere">
              <TriangleAlert size={16} className="shrink-0 text-warning" aria-hidden />{alert}
            </li>
          ))}
        </ul>
      )}
      {state === 'ready' && thresholds.length > 0 && (
        <details className="border-t border-border px-5 py-3 text-sm">
          <summary className="cursor-pointer font-medium">{t('settings.alertsCard.title')} · {thresholds.length}</summary>
          <ul className="max-h-52 divide-y divide-border overflow-auto">
            {thresholds.map(route => (
              <li key={route.id} className="flex items-center justify-between gap-3 py-2">
                <span className="wrap-anywhere">
                  {route.remark || route.id}
                  {(route.traffic_limit_bytes ?? 0) <= 0 && (
                    <span className="block text-xs text-muted-foreground">{t('dashboard.alerts.noLimit')}</span>
                  )}
                </span>
                <span className="rv-badge">{route.traffic_alert_pct}%</span>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted-foreground">{t('dashboard.alerts.deliveryHint')}</p>
          <Link to={admin ? '/routes' : '/portal'} className="ov-link mt-2">
            {t(admin ? 'settings.alertsCard.readOnlyNote' : 'dashboard.rules.manage')}
          </Link>
        </details>
      )}
    </section>
  );
}
