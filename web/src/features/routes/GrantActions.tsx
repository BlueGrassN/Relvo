import { Panel, usePanel } from '../../components/shared/Panel';
import { Gauge } from 'lucide-react';
import { useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { adjustGrant, extendGrant, grantTarget, grantTargetKey, quotaNumber, removeGrant, resetGrant, useQuotaWrite, type QuotaGrantResponse } from './quotaLifecycle';
import type { GrantPolicyChoice } from './useGrantPolicyChoice';

const inputClass = 'rv-field mt-1';
const smallButtonClass = 'rv-btn text-xs';

export function GrantActions({ grant, scope }: { grant: QuotaGrantResponse; scope: GrantPolicyChoice }) {
  const { t } = useTranslation('billing');
  const { run, busy, error, clearError } = useQuotaWrite(scope, 'grant');
  const [delta, setDelta] = useState('');
  const [days, setDays] = useState('');
  const [draft, setDraft] = useState<{
    action: 'reset' | 'remove';
    target: ReturnType<typeof grantTarget>;
    owner: string | null;
  } | null>(null);
  const confirmation = draft && draft.owner === scope.key && grantTargetKey(draft.target) === grantTargetKey(grant)
    ? draft : null;
  const active = useRef<typeof confirmation>(null);
  useLayoutEffect(() => {
    active.current = confirmation;
    return () => { active.current = null; };
  }, [confirmation]);
  const [open, setOpen] = useState(false);
  const panel = usePanel(() => { clearError(); setDraft(null); setOpen(false); });
  const [removed, setRemoved] = useState(false);
  const deltaValue = Number(delta);
  const validDelta = /^[+-]?\d+$/.test(delta.trim()) && Number.isSafeInteger(deltaValue);
  const daysValue = quotaNumber(days, 2147483647);

  if (removed) return <p role="status">{t('quota.write.grantRemoved')}</p>;

  function start(action: 'reset' | 'remove') {
    clearError();
    setDraft({ action, target: grantTarget(grant), owner: scope.key });
  }

  function confirm() {
    if (!confirmation || active.current !== confirmation
      || grantTargetKey(confirmation.target) !== grantTargetKey(grant)) return;
    const { action, target } = confirmation;
    if (action === 'reset') {
      void run(() => resetGrant(target.id), () => setDraft(null));
    } else {
      void run((current) => removeGrant(target, () => current() && active.current === confirmation),
        () => setRemoved(true), true);
    }
  }

  return (
    <>
      <button className="rv-btn mt-3" type="button" onClick={() => setOpen(true)}>
        {t('quota.manage')} <code className="text-xs text-muted-foreground">{grant.id.slice(0, 8)}</code>
      </button>
      <Panel panel={panel} icon={Gauge} open={open} busy={busy} title={t('quota.manage')}>
        <div className="rv-panel-body space-y-4">
          <p className="break-all text-xs text-muted-foreground">
            {t('quota.write.grantIdentity', { grant: grant.id, workspace: grant.workspace_id, policy: grant.policy_id })}
          </p>
          {confirmation ? (
            <div className="rt-grant-confirm">
              <p className="break-all text-sm">
                {t(confirmation.action === 'remove' ? 'quota.write.grantWarning' : 'quota.write.resetWarning',
                  { grant: grant.id, workspace: grant.workspace_id })}
              </p>
              <button type="button" className="rv-btn rv-danger text-xs" disabled={busy} onClick={confirm}>
                {t(confirmation.action === 'remove' ? 'quota.write.confirmRemove' : 'quota.write.resetConfirm')}
              </button>
              <button type="button" className={smallButtonClass} disabled={busy} onClick={() => { clearError(); setDraft(null); }}>
                {t('quota.write.cancel')}
              </button>
            </div>
          ) : (
            <div className="rt-grant-inputs">
              <label className="text-xs text-muted-foreground">
                {t('quota.write.deltaBytes')}
                <input className={inputClass} inputMode="text" value={delta} disabled={busy}
                  onChange={(e) => setDelta(e.target.value)} placeholder="1073741824" />
              </label>
              <button type="button" className={smallButtonClass} disabled={busy || !validDelta}
                onClick={() => void run(() => adjustGrant(grant.id, { delta_bytes: deltaValue }), () => setDelta(''))}>
                {t('quota.write.adjust')}
              </button>
              <label className="text-xs text-muted-foreground">
                {t('quota.write.extendDays')}
                <input className={inputClass} inputMode="numeric" value={days} disabled={busy}
                  onChange={(e) => setDays(e.target.value)} placeholder="30" />
              </label>
              <button type="button" className={smallButtonClass} disabled={busy || !daysValue}
                onClick={() => daysValue && void run(() => extendGrant(grant.id, { extend_days: daysValue }), () => setDays(''))}>
                {t('quota.write.extend')}
              </button>
              <button type="button" className={smallButtonClass} disabled={busy} onClick={() => start('reset')}>
                {t('quota.write.reset')}
              </button>
              <button type="button" className="rv-btn rv-danger text-xs" disabled={busy}
                onClick={() => start('remove')}>
                {t('quota.write.removeGrant')}
              </button>
            </div>
          )}
          {error ? <p role="alert" className="text-xs text-danger">{error}</p> : null}
        </div>
      </Panel>
    </>
  );
}
