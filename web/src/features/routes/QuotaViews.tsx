import { Panel, usePanel } from '../../components/shared/Panel';
import { Gauge, Layers, PlusCircle, WalletCards } from 'lucide-react';
import { TrafficMeter } from './RuleDisplay';
import './quotas.css';
import { PortalExtensionContext } from '../portal/extensions';
import { useContext, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { ADMIN_ROLES } from '../auth/authApi';
import type { SessionContextValue } from '../auth/useSession';
import { GrantActions } from './GrantActions';
import { QuotaPolicyActions, QuotaPolicyForm } from './QuotaPolicyActions';
import { grantTargetKey, invalidateQuota, quotaNumber } from './quotaLifecycle';
import { formatBytes } from './routeForm';
import { localizedError } from './routeErrors';
import { useGrantPolicyChoice, type GrantPolicyChoice } from './useGrantPolicyChoice';
import { QuotaPagination } from './QuotaPagination';
import { useQuotaPagination, type QuotaPager } from './useQuotaPagination';
import {
  createGrant, listGrants, listPolicies,
  type QuotaGrantResponse,
  type QuotaPolicyResponse,
} from './routesApi';

const inputClass = 'rv-field mt-1';
const primaryButtonClass = 'rv-btn rv-primary';
function usagePct(used: number, total: number): number {
  if (!total || total <= 0) return 0;
  return Math.min(100, Math.round((used / total) * 100));
}

interface GrantCardDisplay {
  expiry: ReactNode;
  remaining: number | null;
  remainingLabel: string;
}

export interface GrantCardProps {
  grant: QuotaGrantResponse;
  actions?: ReactNode;
  /** Selected explicitly by the portal. Usage, limit and actions are unchanged. */
  display?: GrantCardDisplay;
}

export function GrantCard(props: GrantCardProps) {
  const { t } = useTranslation('billing');
  const View = useContext(PortalExtensionContext).Grant ?? QuotaBalanceCard;
  const actions = props.grant.read_only !== false
    ? <p className="text-xs text-muted-foreground">{t('quota.readOnly')}</p>
    : props.actions;
  return <View {...props} actions={actions} />;
}

export function QuotaBalanceCard({ grant, actions, display, caption, total, available, details }: GrantCardProps & {
  caption?: string; total?: string; available?: string; details?: ReactNode;
}) {
  const { t, i18n } = useTranslation('billing');
  const pct = usagePct(grant.used_bytes, grant.total_bytes);
  const remaining = display ? display.remaining : Math.max(0, grant.total_bytes - grant.used_bytes);
  return (
    <div className="rv-card rt-balance">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="rt-quota-caption"><Gauge aria-hidden />{caption || t('quota.packageBalance')}</span>
        <span className="text-xs text-muted-foreground">
          {display ? display.expiry : grant.expires_at ? `${t('quota.expiresAt')}: ${new Date(grant.expires_at).toLocaleString(i18n.language)}` : t('quota.perpetual')}
        </span>
      </div>
      <TrafficMeter percent={pct} label={t('quota.used')} />
      <dl className="rt-balance-stats">
        <div><dt className="text-xs text-muted-foreground">{t('quota.used')}</dt><dd>{formatBytes(grant.used_bytes, i18n.language)}</dd></div>
        <div>
          <dt className="text-xs text-muted-foreground">{display?.remainingLabel ?? t('quota.remaining')}</dt>
          <dd>{remaining === null ? '—' : available ?? formatBytes(remaining, i18n.language)}</dd>
        </div>
        <div><dt className="text-xs text-muted-foreground">{t('quota.limit')}</dt><dd>{total ?? formatBytes(grant.total_bytes, i18n.language)}</dd></div>
        {details}
      </dl>
      {grant.reset_at ? (
        <p className="mt-1 text-xs text-muted-foreground">{t('quota.resetAt')}: {new Date(grant.reset_at).toLocaleString(i18n.language)}</p>
      ) : null}
      {actions}
    </div>
  );
}

/** Admin create-grant form (workspace + policy + total bytes). */
interface GrantFormProps {
  choice?: GrantPolicyChoice;
  workspaceId?: string;
  pager?: QuotaPager;
  openGrant?: boolean;
}

function CreateGrant(props: GrantFormProps) {
  const { t } = useTranslation('billing');
  const [open, setOpen] = useState(props.openGrant === true);
  const [busy, setBusy] = useState(false);
  const panel = usePanel(() => setOpen(false));
  if (!props.workspaceId) return <p className="text-xs text-muted-foreground">{t('quota.write.workspaceMissing')}</p>;
  return (
    <>
      <button type="button" className="rv-btn" onClick={() => setOpen(true)}>
        <PlusCircle aria-hidden />{t('quota.write.createGrant')}
      </button>
      <Panel panel={panel} open={open} busy={busy} icon={Gauge} title={t('quota.write.createGrant')}>
        <CreateGrantForm key={props.pager?.page} {...props} onBusy={setBusy} onClose={panel.close} />
      </Panel>
    </>
  );
}

export function CreateGrantForm({ choice, workspaceId, pager, onBusy, onClose }: GrantFormProps & {
  onBusy?: (busy: boolean) => void; onClose?: () => void;
}) {
  const { t, i18n } = useTranslation('billing');
  const { t: tr } = useTranslation('routes');
  const queryClient = useQueryClient();
  const [policyId, setPolicyId] = useState('');
  const [totalBytes, setTotalBytes] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [created, setCreated] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(false);
  const sending = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; onBusy?.(false); };
  }, [onBusy]);

  const options = choice?.options ?? [];
  const selectedId = options.some((policy) => policy.id === policyId) ? policyId : '';
  const totalValue = Number(totalBytes);
  const validTotal = quotaNumber(totalBytes) !== null;
  const policyNotice = choice?.status === 'pending' ? 'quota.write.policyPending'
    : choice?.status !== 'ready' ? 'quota.write.policyUnconfirmed'
      : policyId && !selectedId ? 'quota.write.policyNotListed'
        : options.length === 0 ? 'quota.write.policyEmpty' : null;

  if (!workspaceId) return <p className="text-xs text-muted-foreground">{t('quota.write.workspaceMissing')}</p>;

  const submit = async () => {
    if (!choice || !mounted.current || sending.current || !validTotal || !policyId
      || !choice.current()?.some((policy) => policy.id === policyId)) return;
    sending.current = true;
    setCreated(false);
    setBusy(true);
    onBusy?.(true);
    setError(null);
    try {
      await createGrant({
        workspace_id: workspaceId,
        policy_id: policyId,
        total_bytes: totalValue,
        ...(expiresAt ? { expires_at: new Date(expiresAt).toISOString() } : {}),
      });
      if (mounted.current && choice.ownsDraft()) {
        setCreated(true);
        setTotalBytes('');
        setExpiresAt('');
      }
      invalidateQuota(queryClient, 'grant');
    } catch (e) {
      if (mounted.current && choice.ownsDraft()) setError(localizedError(e, tr));
    } finally {
      sending.current = false;
      if (mounted.current) { setBusy(false); onBusy?.(false); }
    }
  };

  return (
    <form className="rv-panel-form" onChange={() => setCreated(false)} onSubmit={(e) => { e.preventDefault(); void submit(); }}>
      <div className="rv-panel-body rt-quota-form">
        <p className="text-sm break-all">{t('setup.target', { workspace: workspaceId })}</p>
        {pager ? <QuotaPagination pager={pager} disabled={busy} /> : null}
        <div className="rt-quota-fields">
          <label className="text-xs text-muted-foreground">
            {t('quota.write.policy')}
            <select className={inputClass} value={selectedId} disabled={busy || options.length === 0} onChange={(e) => {
              const id = e.target.value;
              if (!sending.current && choice?.current()?.some((policy) => policy.id === id)) setPolicyId(id);
            }}>
              <option value="" disabled>{t('quota.write.policyChoose')}</option>
              {options.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
          <label className="text-xs text-muted-foreground">
            {t('quota.write.totalBytes')}
            <input className={inputClass} inputMode="numeric" value={totalBytes} disabled={busy}
              onChange={(e) => setTotalBytes(e.target.value)} placeholder="10737418240" />
            <small>{validTotal ? formatBytes(totalValue, i18n.language) : '10 GiB = 10737418240 B'}</small>
          </label>
          <label className="text-xs text-muted-foreground">
            {t('quota.expiresAt')}
            <input className={inputClass} type="datetime-local" value={expiresAt} disabled={busy}
              onChange={(e) => setExpiresAt(e.target.value)} />
          </label>
        </div>
        {policyNotice ? <p role="status" className="text-xs text-muted-foreground">{t(policyNotice)}</p> : null}
        {created && <p role="status" className="text-accent">{t('quota.created')}</p>}
        {error && <p role="alert" className="text-xs text-danger">{error}</p>}
      </div>
      <footer className="rv-panel-foot">
        {onClose && <button type="button" disabled={busy} className="rv-btn" onClick={onClose}>{t('quota.write.cancel')}</button>}
        <button type="submit" className={primaryButtonClass} disabled={busy || !selectedId || !validTotal}>
          {t('quota.write.createGrant')}
        </button>
      </footer>
    </form>
  );
}

export function PolicySummary({ policy, actions }: { policy: QuotaPolicyResponse; actions?: ReactNode }) {
  const { t, i18n } = useTranslation('billing');
  const { t: tr } = useTranslation('routes');
  return (
    <div className="rv-card rt-policy">
      <p className="rt-quota-caption"><Layers aria-hidden />{policy.name}</p>
      <dl className="rt-policy-stats">
        <div><dt className="text-muted-foreground">{t('quota.trafficLimit')}</dt><dd>{formatBytes(policy.traffic_limit_bytes, i18n.language)}</dd></div>
        <div><dt className="text-muted-foreground">{t('quota.maxRules')}</dt><dd>{policy.max_rules}</dd></div>
        <div><dt className="text-muted-foreground">{t('quota.maxPorts')}</dt><dd>{policy.max_ports}</dd></div>
        <div><dt className="text-muted-foreground">{t('quota.resetCycle')}</dt><dd>{tr(`resetCycle.${policy.reset_cycle}`)}</dd></div>
        <div><dt className="text-muted-foreground">{t('quota.allowDirect')}</dt><dd>{policy.allow_direct ? t('quota.yes') : t('quota.no')}</dd></div>
        <div><dt className="text-muted-foreground">{t('quota.allowUdp')}</dt><dd>{policy.allow_udp ? t('quota.yes') : t('quota.no')}</dd></div>
        <div><dt className="text-muted-foreground">{t('quota.cutoffMode')}</dt><dd>{tr(`cutoff.${policy.cutoff_mode}`)}</dd></div>
      </dl>
      {(policy.allowed_ingress_group_ids.length > 0 || policy.allowed_egress_group_ids.length > 0) ? (
        <p className="mt-2 break-all text-xs text-muted-foreground">
          {t('quota.allowedGroups')}: {[...policy.allowed_ingress_group_ids, ...policy.allowed_egress_group_ids].join(', ')}
        </p>
      ) : null}
      {actions}
    </div>
  );
}

function ReadOnlyQuotaSection({ workspaceId }: { workspaceId?: string }) {
  const { t } = useTranslation('routes');
  const grants = useQuery({ queryKey: ['quota-grants', workspaceId], queryFn: () => listGrants(workspaceId) });
  const policies = useQuery({ queryKey: ['quota-policies'], queryFn: () => listPolicies() });
  return (
    <>
      {grants.isError ? <p role="alert">{localizedError(grants.error, t)}</p> : null}
      {policies.isError ? <p role="alert">{localizedError(policies.error, t)}</p> : null}
      <QuotaSection grants={grants.isSuccess && !grants.isPlaceholderData ? grants.data.items : []}
        policies={policies.isSuccess && !policies.isPlaceholderData ? policies.data.items : []} />
    </>
  );
}

export function AdminQuotaSection({ session, workspaceId, openGrant }: {
  session: SessionContextValue; workspaceId?: string; openGrant?: boolean;
}) {
  const { scope, picker, grantPolicyChoice } = useGrantPolicyChoice(session, workspaceId);
  const grants = useQuotaPagination('grants', scope, ({ scope, page, per_page }, signal) =>
    listGrants(scope.workspaceId, { page, per_page }, signal));
  const policies = useQuotaPagination('policies', scope, ({ page, per_page }, signal) =>
    listPolicies({ page, per_page }, signal));
  if (!scope) {
    return session.status === 'authenticated' && session.error == null && session.me && !ADMIN_ROLES.has(session.me.role)
      ? <ReadOnlyQuotaSection workspaceId={workspaceId} /> : null;
  }
  return (
    <QuotaSection grants={grants.items} policies={policies.items} isAdmin
      canManagePolicies={session.me?.role === 'super_admin'} workspaceId={workspaceId} openGrant={openGrant}
      grantPolicyChoice={grantPolicyChoice} pagination={{ grants: grants.pager, policies: policies.pager, picker }} />
  );
}

function rowScope(admin: GrantPolicyChoice | null, pager?: QuotaPager): GrantPolicyChoice | null {
  if (!admin || !pager) return admin;
  return {
    ...admin,
    key: JSON.stringify([admin.key, pager.list, pager.page]),
    ownsDraft: () => pager.current() && admin.ownsDraft(),
    canWrite: () => pager.current() && admin.canWrite(),
  };
}

export function QuotaSection({ grants, policies, workspaceId, isAdmin = false, canManagePolicies = false, grantCards, grantPolicyChoice, pagination, openGrant }: {
  openGrant?: boolean;
  pagination?: { grants: QuotaPager; policies: QuotaPager; picker: QuotaPager };
  grants: readonly QuotaGrantResponse[]; policies: readonly QuotaPolicyResponse[];
  /** Workspace for the admin create-grant form (defaults to the session tenant). */
  workspaceId?: string;
  /** Optional portal-specific rendering of the supplied grant rows. */
  grantCards?: ReactNode;
  grantPolicyChoice?: GrantPolicyChoice;
  /** Admin-gated write forms; read-only otherwise (portal home). */
  isAdmin?: boolean;
  /** Policies are global, independent of workspace grant administration. */
  canManagePolicies?: boolean;
}) {
  const { t } = useTranslation('billing');
  const admin = isAdmin && grantPolicyChoice?.key ? grantPolicyChoice : null;
  const grantScope = rowScope(admin, pagination?.grants);
  const policyScope = canManagePolicies ? rowScope(admin, pagination?.policies) : null;
  if (!isAdmin && grants.length === 0 && policies.length === 0) return null;
  return (
    <section id="rule-quotas" tabIndex={-1} aria-label={t('title')} className="rt-quotas rt-admin-quotas">
      <h2><WalletCards aria-hidden />{t('title')}</h2>
      {isAdmin ? (
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t('quota.setup')}>
          <CreateGrant openGrant={openGrant} key={grantPolicyChoice?.key} choice={grantPolicyChoice} workspaceId={workspaceId} pager={pagination?.picker} />
          {admin && canManagePolicies ? <QuotaPolicyForm key={admin.key} scope={admin} /> : null}
        </div>
      ) : null}
      {admin && workspaceId && <p className="text-sm break-all">{t('setup.target', { workspace: workspaceId })}</p>}
      {pagination ? <QuotaPagination pager={pagination.grants} /> : null}
      {pagination?.grants.total === 0 ? <p className="rt-quota-empty">{t('quota.emptyGrants')}</p> : null}
      {grantCards ?? grants.map((g) => (
        <GrantCard key={g.id} grant={g} actions={g.read_only === false && grantScope && (!workspaceId || workspaceId === g.workspace_id)
          ? <GrantActions key={JSON.stringify([grantScope.key, grantTargetKey(g)])} grant={g} scope={grantScope} />
          : null} />
      ))}
      {pagination ? <QuotaPagination pager={pagination.policies} /> : null}
      {pagination?.policies.total === 0 ? <p className="rt-quota-empty">{t('quota.emptyPolicies')}</p> : null}
      {policies.map((p) => (
        <PolicySummary key={p.id} policy={p} actions={policyScope
          ? <QuotaPolicyActions key={JSON.stringify([policyScope.key, p])} policy={p} scope={policyScope} />
          : null} />
      ))}
    </section>
  );
}
