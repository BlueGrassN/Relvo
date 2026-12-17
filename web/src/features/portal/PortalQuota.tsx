import { WalletCards } from 'lucide-react';
import { useEffect, useMemo, useReducer } from 'react';
import { useTranslation } from 'react-i18next';
import { QuotaPagination } from '../routes/QuotaPagination';
import { GrantCard, PolicySummary } from '../routes/QuotaViews';
import type { PortalQuotaRead } from './usePortalQuota';
import type { QuotaGrantResponse, QuotaPolicyResponse } from '../routes/routesApi';
import { scheduleExpiry } from './PortalAnnouncements';

type Expiry =
  | { kind: 'noExpiry' | 'unknownExpiry' }
  | { kind: 'dated'; instant: number; deadline: number };

const WIRE_TIME = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

export function readExpiry(value: unknown): Expiry {
  if (value === null || value === undefined) return { kind: 'noExpiry' };
  const match = typeof value === 'string' ? WIRE_TIME.exec(value) : null;
  if (!match || match[0] !== value) return { kind: 'unknownExpiry' };

  const [, date, fraction = '', zone] = match;
  const wall = `${date}.${fraction.padEnd(3, '0').slice(0, 3)}`;
  const utcWall = new Date(`${wall}Z`);
  const instant = Date.parse(`${wall}${zone}`);
  // Some engines normalize an impossible day or 24:00 instead of rejecting
  // it. Round-trip the written calendar fields before applying the offset.
  if (!Number.isFinite(instant) || !Number.isFinite(utcWall.getTime()) || utcWall.toISOString() !== `${wall}Z`) {
    return { kind: 'unknownExpiry' };
  }
  // Date.now() has millisecond precision. A fractional remainder expires
  // on the first clock tick at or after that instant, not one tick early.
  return { kind: 'dated', instant, deadline: instant + (/[1-9]/.test(fraction.slice(3)) ? 1 : 0) };
}

/** Only a local clock signal. Never reads or invalidates server data. */
export function watchQuotaClock(deadline: number, refresh: () => void): () => void {
  const cancelExpiry = Number.isFinite(deadline) ? scheduleExpiry(deadline, refresh) : undefined;
  const onVisibility = () => {
    if (document.visibilityState === 'visible') refresh();
  };
  document.addEventListener('visibilitychange', onVisibility);
  return () => {
    cancelExpiry?.();
    document.removeEventListener('visibilitychange', onVisibility);
  };
}

const action = 'rv-btn text-xs';

export function QuotaControls({ read }: { read: PortalQuotaRead<unknown> }) {
  const { t } = useTranslation('billing');
  const { t: common } = useTranslation('common');
  const { pager, kind } = read;
  if (kind === 'ready') return pager.pages > 1 ? <QuotaPagination pager={pager} /> : null;
  const failed = kind === 'unavailable';
  return (
    <div className="rv-card pt-quota-state" role="group" aria-label={t(`quota.pagination.${pager.list}`)}>
      <p role={failed ? 'alert' : 'status'} className={failed ? 'text-danger' : 'text-muted-foreground'}>
        {t(`portalQuota.${pager.list}.${kind}`)}
      </p>
      {pager.page > 1 ? (
        <button type="button" className={action} onClick={() => pager.go(1)}>{t('quota.pagination.first')}</button>
      ) : null}
      {failed ? (
        <button type="button" className={action} onClick={pager.reload} disabled={read.fetching}>
          {common('actions.reload')}
        </button>
      ) : null}
    </div>
  );
}

export function PortalQuota({ grants, policies }: {
  grants: PortalQuotaRead<QuotaGrantResponse>;
  policies: PortalQuotaRead<QuotaPolicyResponse>;
}) {
  const { t, i18n } = useTranslation('billing');
  const [clockRevision, refreshClock] = useReducer((n: number) => n + 1, 0);
  const grantItems = grants.items;
  const entries = useMemo(() => grantItems.map((grant) => ({
    grant, expiry: readExpiry(grant.expires_at),
  })), [grantItems]);
  const now = Date.now();
  let hasDatedGrant = false;
  let nextDeadline = Infinity;
  for (const { expiry } of entries) {
    if (expiry.kind !== 'dated') continue;
    hasDatedGrant = true;
    if (expiry.deadline > now) nextDeadline = Math.min(nextDeadline, expiry.deadline);
  }

  // Re-arm on visibility changes even if the next date is unchanged: the
  // device clock may have moved. Keep listening after the last expiry, too.
  useEffect(() => {
    if (hasDatedGrant) return watchQuotaClock(nextDeadline, refreshClock);
  }, [clockRevision, hasDatedGrant, nextDeadline]);

  const grantCards = entries.length === 0 ? undefined : (
    <div className="pt-quota-grid">
      <p className="text-xs text-muted-foreground">{t('portalQuota.deviceClock')}</p>
      {entries.map(({ grant, expiry }) => {
        const expired = expiry.kind === 'dated' && expiry.deadline <= now;
        const remaining = expiry.kind === 'unknownExpiry' ? null
          : expired ? 0 : Math.max(0, grant.total_bytes - grant.used_bytes);
        const expiryText = expiry.kind === 'dated' ? (
          <>
            {expired ? <><strong className="mr-1 text-danger">{t('portalQuota.expired')}</strong>{' '}</> : null}
            {t('quota.expiresAt')}: {new Date(expiry.instant).toLocaleString(i18n.language)}
          </>
        ) : t(`portalQuota.${expiry.kind}`);
        return (
          <GrantCard key={grant.id} grant={grant} display={{
            expiry: expiryText,
            remaining,
            remainingLabel: t('portalQuota.remaining'),
          }} />
        );
      })}
    </div>
  );

  return (
    <section aria-label={t('title')} id="portal-balance" tabIndex={-1} className="rt-quotas">
      <h2><WalletCards aria-hidden />{t('title')}</h2>
      <QuotaControls read={grants} />
      {grantCards}
      <QuotaControls read={policies} />
      {policies.kind === 'ready' ? (
        <div className="pt-quota-grid">
          {policies.items.map((policy) => <PolicySummary key={policy.id} policy={policy} />)}
        </div>
      ) : null}
    </section>
  );
}
