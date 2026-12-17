import { Panel, usePanel } from '../../components/shared/Panel';
import { Layers, PlusCircle } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  createPolicy, numericFields, policyChanges, policyDraft, policyValues, useQuotaWrite, writePolicy,
  type PolicyDraft, type QuotaPolicyResponse,
} from './quotaLifecycle';
import type { GrantPolicyChoice } from './useGrantPolicyChoice';

const inputClass = 'rv-field mt-1';
const primaryButtonClass = 'rv-btn rv-primary';
const smallButtonClass = 'rv-btn text-xs';

type PolicyProps = { scope: GrantPolicyChoice; policy: QuotaPolicyResponse };

export function QuotaPolicyActions({ policy, scope }: PolicyProps) {
  const { t } = useTranslation('billing');
  const { run, busy, error, clearError } = useQuotaWrite(scope, 'policy');
  const [action, setAction] = useState<'edit' | 'delete' | 'deleted' | null>(null);
  const close = () => { clearError(); setAction(null); };

  if (action === 'deleted') return <p role="status">{t('quota.write.policyDeleted')}</p>;

  return (
    <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-border pt-2">
      {action === 'edit' && <QuotaPolicyForm scope={scope} policy={policy} onClose={close} />}
      <span className="break-all font-mono text-xs text-muted-foreground">{policy.id}</span>
      {action === 'delete' ? (
        <>
          <p className="w-full break-all">{t('quota.write.policyWarning', { name: policy.name, policy: policy.id })}</p>
          <button type="button" className="rv-btn rv-danger text-xs" disabled={busy}
            onClick={() => void run((current) => writePolicy(policy, 'delete', current), () => setAction('deleted'), true)}>
            {t('quota.write.confirmDelete')}
          </button>
          <button type="button" className={smallButtonClass} disabled={busy} onClick={close}>
            {t('quota.write.cancel')}
          </button>
        </>
      ) : (
        <>
          <button type="button" className={smallButtonClass} onClick={() => setAction('edit')}>
            {t('quota.write.editPolicy')}
          </button>
          <button type="button" className="rv-btn rv-danger text-xs" onClick={() => setAction('delete')}>
            {t('quota.write.deletePolicy')}
          </button>
        </>
      )}
      {error ? <p role="alert" className="text-xs text-danger">{error}</p> : null}
    </div>
  );
}

export function QuotaPolicyForm({ policy, scope, onClose }: {
  scope: GrantPolicyChoice; policy?: QuotaPolicyResponse; onClose?: () => void;
}) {
  const { t } = useTranslation('billing');
  const { t: tr } = useTranslation('routes');
  const { run, busy, error } = useQuotaWrite(scope, 'policy');
  const [open, setOpen] = useState(false);
  const panel = usePanel(onClose ?? (() => setOpen(false)));
  const [draft, setDraft] = useState(() => policyDraft(policy));
  const [created, setCreated] = useState(false);
  const values = policyValues(draft);
  const changes = policy && values ? policyChanges(policy, values) : null;
  const unchanged = changes !== null && Object.keys(changes).length === 0;
  const numberLabels = {
    traffic_limit_bytes: t('quota.write.trafficLimitBytes'),
    max_rules: t('quota.maxRules'),
    max_ports: t('quota.maxPorts'),
  };
  const update = (patch: Partial<PolicyDraft>) => setDraft((prior) => ({ ...prior, ...patch }));

  function submit() {
    if (!values || unchanged || busy) return;
    if (policy && changes) {
      void run((current) => writePolicy(policy, changes, current), panel.close);
    } else if (!policy) {
      void run(() => createPolicy({ ...values, allowed_ingress_group_ids: [], allowed_egress_group_ids: [] }),
        () => { update({ name: '' }); setCreated(true); });
    }
  }

  return (
    <>
      {!policy && <button className="rv-btn" type="button" onClick={() => setOpen(true)}>
        <PlusCircle aria-hidden />{t('quota.write.createPolicy')}
      </button>}
      <Panel panel={panel} open={Boolean(policy) || open} busy={busy} icon={Layers}
        title={t(policy ? 'quota.write.editPolicy' : 'quota.write.createPolicy')}
        subtitle={policy && t('quota.write.editing', { name: policy.name, policy: policy.id })}>
        <form className="rv-panel-form" onChange={() => setCreated(false)}
          onSubmit={(e) => { e.preventDefault(); submit(); }}>
          <div className="rv-panel-body rt-quota-form">
            {policy ? <p className="text-xs">{t('quota.write.sharedPolicy')}</p> : null}
            <p className="text-xs text-muted-foreground">{t('quota.ruleBandwidth')}</p>
            <div className="rt-quota-fields">
              <label className="text-xs text-muted-foreground">{t('quota.write.name')}
                <input className={inputClass} value={draft.name} disabled={busy} onChange={(e) => update({ name: e.target.value })} />
              </label>
              {numericFields.map((key) => (
                <label key={key} className="text-xs text-muted-foreground">{numberLabels[key]}
                  <input className={inputClass} inputMode="numeric" value={draft[key]} disabled={busy}
                    onChange={(e) => update({ [key]: e.target.value })} />
                </label>
              ))}
              <label className="text-xs text-muted-foreground">{t('quota.resetCycle')}
                <select className={inputClass} value={draft.reset_cycle} disabled={busy}
                  onChange={(e) => update({ reset_cycle: e.target.value as PolicyDraft['reset_cycle'] })}>
                  {(['none', 'monthly', 'rolling_30d'] as const).map((v) => <option key={v} value={v}>{tr(`resetCycle.${v}`)}</option>)}
                </select>
              </label>
              <label className="text-xs text-muted-foreground">{t('quota.cutoffMode')}
                <select className={inputClass} value={draft.cutoff_mode} disabled={busy}
                  onChange={(e) => update({ cutoff_mode: e.target.value as PolicyDraft['cutoff_mode'] })}>
                  {(['hard_cut', 'graceful_drain'] as const).map((v) => <option key={v} value={v}>{tr(`cutoff.${v}`)}</option>)}
                </select>
              </label>
              <div className="flex flex-wrap items-center gap-4 text-sm">
                <label className="flex items-center gap-1.5">
                  <input type="checkbox" checked={draft.allow_direct} disabled={busy} onChange={(e) => update({ allow_direct: e.target.checked })} className="h-4 w-4 accent-primary" />
                  {t('quota.allowDirect')}
                </label>
                <label className="flex items-center gap-1.5">
                  <input type="checkbox" checked={draft.allow_udp} disabled={busy} onChange={(e) => update({ allow_udp: e.target.checked })} className="h-4 w-4 accent-primary" />
                  {t('quota.allowUdp')}
                </label>
              </div>
            </div>
            {!values && draft.name.trim() !== '' ? <p role="alert" className="text-xs text-danger">{t('quota.write.invalidNumbers')}</p> : null}
            {created && <p role="status" className="text-accent">{t('quota.created')}</p>}
            {error && <p role="alert" className="text-xs text-danger">{error}</p>}
          </div>
          <footer className="rv-panel-foot">
            <button type="button" className="rv-btn" disabled={busy} onClick={panel.close}>{t('quota.write.cancel')}</button>
            <button type="submit" className={primaryButtonClass} disabled={busy || !values || unchanged}>
              {t(policy ? 'quota.write.savePolicy' : 'quota.write.createPolicy')}
            </button>
          </footer>
        </form>
      </Panel>
    </>
  );
}
