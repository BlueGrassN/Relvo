import { ListChecks, ArrowRight, ChevronRight, Gauge, Network, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import type { RouteRow } from './dashboardApi';

const portalActions = [
  { key: 'workspace', path: '/portal', icon: Gauge },
  { key: 'security', path: '/account/security', icon: ShieldCheck },
  { key: 'status', path: '/status', icon: Network },
];

function PortalStart() {
  const { t } = useTranslation('settings');
  return (
    <section className="rv-card ov-start">
      <header className="rv-card-head">
        <h2 className="flex items-center gap-2"><ListChecks size={18} aria-hidden />{t('dashboard.start.title')}</h2>
      </header>
      <div className="ov-actions">
        {portalActions.map(({ key, path, icon: Icon }) => (
          <Link className="ov-action" key={path} to={path} state={{ viewMode: 'portal' }}>
            <span className="ov-icon"><Icon size={17} aria-hidden /></span>
            <div>
              <h3 className="font-semibold">{t('dashboard.start.' + key)}</h3>
              <p className="mt-1 text-xs text-muted-foreground">{t('dashboard.start.' + key + 'Hint')}</p>
            </div>
            <ChevronRight size={16} aria-hidden />
          </Link>
        ))}
      </div>
    </section>
  );
}

const lifecycleRows = [
  ['active', 'var(--primary)'],
  ['suspended', 'var(--muted)'],
  ['expired_suspended', 'var(--warning)'],
  ['quota_exceeded', 'var(--danger)'],
  ['other', 'var(--ov-violet)'],
] as const;

function RuleRing({ routes }: { routes: readonly RouteRow[] }) {
  const { t, i18n } = useTranslation('settings');
  const counts = new Map<string, number>();
  for (const { lifecycle_state: state } of routes) {
    const category = lifecycleRows.some(([key]) => key === state) ? state : 'other';
    counts.set(category, (counts.get(category) ?? 0) + 1);
  }
  let offset = 0;
  const rows = lifecycleRows.map(([key, color]) => {
    const count = counts.get(key) ?? 0;
    const length = count / routes.length * 100;
    const start = offset;
    offset += length;
    return { key, color, count, length, start };
  });
  const formatter = new Intl.NumberFormat(i18n.language);
  return (
    <div className="ov-rule-stats">
      <div className="ov-ring">
        <svg viewBox="0 0 100 100" aria-hidden>
          {rows.filter((row) => row.count).map(({ key, color, length, start }) => (
            <circle key={key} cx="50" cy="50" r="44" pathLength="100" stroke={color}
              fill="none" strokeWidth="9" strokeDasharray={`${length} 100`} strokeDashoffset={-start} />
          ))}
        </svg>
        <b className="text-2xl font-semibold tabular-nums">{formatter.format(routes.length)}</b>
        <span className="text-xs text-muted-foreground">{t('dashboard.rules.total')}</span>
      </div>
      <dl className="grid gap-2">
        {rows.filter(({ key, count }) => key !== 'other' || count > 0).map(({ key, color, count }) => (
          <div key={key} className="flex items-center justify-between gap-3">
            <dt className="flex items-center gap-2 text-sm text-muted-foreground">
              <span className="size-2 shrink-0 rounded-full" style={{ background: color }} />
              {t('dashboard.rules.' + key)}
            </dt>
            <dd className="font-semibold tabular-nums">{formatter.format(count)}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function RuleSummary({ routes, admin, error, pending, truncated }: {
  admin: boolean;
  routes: readonly RouteRow[];
  error: boolean;
  pending: boolean;
  truncated: boolean;
}) {
  const { t } = useTranslation('settings');
  if (!error && !pending && routes.length === 0) {
    if (!admin) return <PortalStart />;
    return <Link to="/routes" className="rv-card rv-empty"><ListChecks aria-hidden />{t('dashboard.rules.manage')}</Link>;
  }
  return (
    <section className="rv-card flex flex-col">
      <header className="rv-card-head">
        <h2>{t('dashboard.rules.title')}</h2>
        <Link className="ov-link" to={admin ? '/routes' : '/portal'}>
          {t('dashboard.rules.manage')} <ArrowRight size={15} aria-hidden />
        </Link>
      </header>
      {error ? <p className="rv-empty text-danger" role="alert">{t('dashboard.states.error')}</p>
        : pending ? <p className="rv-empty">{t('dashboard.states.loading')}</p>
        : <RuleRing routes={routes} />}
      {truncated && <p className="px-5 pb-4 text-xs text-warning">{t('dashboard.cards.pageScopedNote', { count: routes.length })}</p>}
    </section>
  );
}
