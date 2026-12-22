import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CircleAlert, CircleCheck, Waypoints } from 'lucide-react';
import { formatBytes } from './routeForm';
import type { RouteResponse } from './routesApi';
import './rules.css';

export function RuleName({ rule }: { rule: RouteResponse }) {
  const { t } = useTranslation('routes');
  return (
    <span className="rt-name">
      <span className="rt-icon" data-protocol={rule.protocol}><Waypoints size={18} aria-hidden /></span>
      <span className="min-w-0">
        <span className="block font-semibold">{rule.remark || t('list.portName', { port: rule.listen_port_start })}</span>
        <span className="block text-xs text-muted-foreground">{t(`protocol.${rule.protocol}`)}</span>
        {!!rule.tags?.length && <bdi title={rule.tags.join(' · ')} className="max-w-28 truncate text-xs text-accent">
          #{rule.tags[0]}{rule.tags.length > 1 ? ' +' + (rule.tags.length - 1) : ''}
        </bdi>}
      </span>
    </span>
  );
}

export function RuleState({ rule }: { rule: RouteResponse }) {
  const { t } = useTranslation('routes');
  return (
    <span className="rv-badge rt-state" data-state={rule.lifecycle_state}>
      {t(`lifecycle.${rule.lifecycle_state}`)}
      {rule.multiplier_override_bps === 0 && <> · {t('billingPreview.free')}</>}
    </span>
  );
}

export function TrafficMeter({ percent, label }: { percent: number; label: string }) {
  return (
    <div className="rt-meter" role="progressbar" aria-valuenow={percent}
      aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <div style={{ width: `${percent}%` }} />
    </div>
  );
}

export function RuleTraffic({ rule, fullDate = false }: { rule: RouteResponse; fullDate?: boolean }) {
  const { t, i18n } = useTranslation('routes');
  const { t: tb } = useTranslation('billing');
  const used = rule.traffic_used_bytes;
  const limit = rule.traffic_limit_bytes;
  return (
    <div className="rt-usage">
      <span className="rt-traffic-values text-muted-foreground">
        <span className="font-medium text-foreground">{formatBytes(used, i18n.language)}</span>
        <span>{limit != null ? `/ ${formatBytes(limit, i18n.language)}` : `· ${t('traffic.unlimited')}`}</span>
      </span>
      {limit != null ? (
        <TrafficMeter percent={limit === 0 ? 100 : Math.min(100, Math.round(100 * used / limit))} label={t('columns.traffic')} />
      ) : null}
      {limit === 0 && <span className="text-danger">{t('traffic.exhausted')}</span>}
      {rule.traffic_reset_at ? (
        <span className="text-muted-foreground">
          {fullDate ? tb('quota.resetAt') : t('traffic.resetAt')}{' '}
          {fullDate ? new Date(rule.traffic_reset_at).toLocaleString(i18n.language)
            : new Date(rule.traffic_reset_at).toLocaleDateString(i18n.language)}
        </span>
      ) : null}
    </div>
  );
}

export function CopyNotice({ message }: { message: string }) {
  const { t } = useTranslation('routes');
  const [hidden, setHidden] = useState(false);
  useEffect(() => {
    const id = window.setTimeout(() => setHidden(true), 4500);
    return () => window.clearTimeout(id);
  }, []);
  if (hidden) return null;
  const failed = message === 'actions.copyFailed';
  const Icon = failed ? CircleAlert : CircleCheck;
  return (
    <p role={failed ? 'alert' : 'status'} className="rt-copy">
      <Icon size={16} aria-hidden />{t(message)}
    </p>
  );
}
