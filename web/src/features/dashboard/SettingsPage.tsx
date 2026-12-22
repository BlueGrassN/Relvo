import { AlertChannelTest } from './AlertChannelTest';
import { CaRotationSettings } from './CaRotationSettings';
import { AgentConnectionSettings } from './AgentConnectionSettings';
import { PageActions } from '../../app/PageActions';
import { Link } from 'react-router';
import { Bell, ChevronDown, DatabaseBackup, Mail, Save, Send, Server, ShieldCheck, Webhook, type LucideIcon } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { canOpenPage } from '../../app/pageAccess';
import { FormField } from '@/components/shared/FormField';
import { useSession } from '@/features/auth/useSession';
import { getBootConfig } from '@/lib/boot';
import { updateSecuritySettings, type RegistrationMode, type SecuritySettings } from '../account/api';
import { RequestError, settingsKey, useSecuritySettings } from '../account/management/shared';
import '../account/management/account.css';

function AlertChannel({ icon: Icon, label, enabled, toggle, pending, children }: {
  icon: LucideIcon;
  label: string;
  enabled: boolean;
  toggle: (enabled: boolean) => void;
  pending: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation('settings');
  return (
    <div className="account-channel">
      <label className="account-toggle px-5 py-4">
        <Icon size={18} className="text-muted-foreground" aria-hidden />
        <span className="font-medium">{label}</span>
        <span className="ml-auto text-xs text-muted-foreground">
          {t(enabled ? 'settings.accountSecurity.on' : 'settings.accountSecurity.off')}
        </span>
        <input type="checkbox" role="switch" checked={enabled} disabled={pending}
          onChange={(event) => toggle(event.target.checked)} />
      </label>
      {enabled && <div className="grid gap-4 px-5 pb-5">{children}</div>}
    </div>
  );
}

type SettingsDraft = Omit<SecuritySettings, 'invite_ttl_hours' | 'alert_smtp_port'> & {
  invite_ttl_hours: string;
  alert_smtp_port: string;
};

function SecuritySettingsForm({ initial }: { initial: SecuritySettings }) {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { me } = useSession();
  // Keep only local edits, so background refreshes can update untouched fields.
  const [edits, setEdits] = useState<Partial<SettingsDraft>>({});
  function edit<K extends keyof SettingsDraft>(key: K, value: SettingsDraft[K]) {
    setEdits(previous => ({ ...previous, [key]: value }));
  }
  const {
    registration_mode: mode, invite_ttl_hours: ttl,
    alert_tg_enabled: tgEnabled, alert_tg_chat_id: tgChatId, alert_tg_api_base: tgApiBase,
    alert_webhook_enabled: webhookEnabled, alert_webhook_url: webhookUrl,
    alert_smtp_enabled: smtpEnabled, alert_smtp_host: smtpHost, alert_smtp_port: smtpPort,
    alert_smtp_from: smtpFrom, alert_smtp_to: smtpTo,
  } = { ...initial, ...edits };
  const mutation = useMutation({
    mutationFn: updateSecuritySettings,
    onSuccess: (next) => {
      queryClient.setQueryData(settingsKey(me?.user_id), next);
      setEdits({});
    },
  });

  // Only send changes visible to the operator. Switching off a channel
  // must not overwrite its previous settings with an unfinished draft.
  const draft: Partial<SecuritySettings> = {
    registration_mode: mode,
    ...(mode === 'invite_only' && { invite_ttl_hours: Number(ttl) }),
    alert_tg_enabled: tgEnabled,
    ...(tgEnabled && {
      alert_tg_chat_id: tgChatId?.trim() || null,
      alert_tg_api_base: tgApiBase?.trim() || null,
    }),
    alert_webhook_enabled: webhookEnabled,
    ...(webhookEnabled && { alert_webhook_url: webhookUrl?.trim() || null }),
    alert_smtp_enabled: smtpEnabled,
    ...(smtpEnabled && {
      alert_smtp_host: smtpHost?.trim() || null,
      alert_smtp_port: Number(smtpPort),
      alert_smtp_from: smtpFrom?.trim() || null,
      alert_smtp_to: smtpTo?.trim() || null,
    }),
  };
  const patch = Object.fromEntries(Object.entries(draft).filter(([key, value]) =>
    Object.hasOwn(edits, key) && value !== (initial[key as keyof SecuritySettings] ?? null)));
  const dirty = Object.keys(patch).length > 0;
  return (
    <form className="account-settings rv-page" onChange={() => mutation.reset()}
      onSubmit={(e) => {
        e.preventDefault();
        if (dirty && !mutation.isPending) mutation.mutate(patch);
      }}>
      <section className="rv-card">
        <header className="rv-card-head">
          <h2><ShieldCheck aria-hidden />{t('settings.accountSecurity.settingsTitle')}</h2>
          {!dirty && mode === 'invite_only' && <Link to="/users" className="text-sm text-primary">{t('settings.invites')}</Link>}
        </header>
        <fieldset className="border-b-0!">
          <div>
            <div className="font-semibold">{t('settings.accountSecurity.registration')}</div>
            <p className="mt-1 text-sm text-muted-foreground">{t('users.mode.' + mode)}</p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <FormField id="acct-reg-mode" label={t('settings.accountSecurity.registrationMode')}>
              <select id="acct-reg-mode" className="rv-field" value={mode} disabled={mutation.isPending}
                onChange={(e) => edit('registration_mode', e.target.value as RegistrationMode)}>
                <option value="admin_only">{t('settings.accountSecurity.modeAdminOnly')}</option>
                <option value="invite_only">{t('settings.accountSecurity.modeInviteOnly')}</option>
                <option value="open">{t('settings.accountSecurity.modeOpen')}</option>
              </select>
            </FormField>
            {mode === 'invite_only' && <FormField id="acct-invite-ttl" label={t('settings.accountSecurity.inviteTtlHours')}>
              <input id="acct-invite-ttl" className="rv-field" type="number" required min={1} max={720} inputMode="numeric" value={ttl}
                disabled={mutation.isPending} onChange={(e) => edit('invite_ttl_hours', e.target.value)} />
            </FormField>}
          </div>
        </fieldset>
      </section>
      <section className="rv-card">
        <header className="rv-card-head">
          <h2><Bell aria-hidden />{t('settings.notifications')}</h2>
          <p className="text-sm text-muted-foreground">{t('settings.notifyHint')}</p>
        </header>
        <AlertChannel icon={Send} label={t('settings.accountSecurity.telegram')} enabled={tgEnabled} toggle={value => edit('alert_tg_enabled', value)} pending={mutation.isPending}>
          <p id="tg-prerequisite" className="text-sm text-muted-foreground wrap-anywhere">
            {t('settings.accountSecurity.telegramSetup')}
          </p>
          <div className="grid gap-3 sm:grid-cols-2">
            <FormField id="acct-tg-chat" label={t('settings.accountSecurity.alertTgChatId')}>
              <input id="acct-tg-chat" required={tgEnabled} className="rv-field" value={tgChatId ?? ''} disabled={mutation.isPending}
                onChange={(e) => edit('alert_tg_chat_id', e.target.value)} />
            </FormField>
            <FormField id="acct-tg-base" label={t('settings.accountSecurity.alertTgApiBase')}>
              <input id="acct-tg-base" type="url" placeholder="https://" className="rv-field" value={tgApiBase ?? ''} disabled={mutation.isPending}
                onChange={(e) => edit('alert_tg_api_base', e.target.value)} />
            </FormField>
          </div>
          <AlertChannelTest key={JSON.stringify(initial)} channel="telegram" blocked={dirty || mutation.isPending} />
        </AlertChannel>
        <AlertChannel icon={Webhook} label={t('settings.accountSecurity.webhook')} enabled={webhookEnabled} toggle={value => edit('alert_webhook_enabled', value)} pending={mutation.isPending}>
          <FormField id="acct-webhook-url" label={t('settings.accountSecurity.alertWebhookUrl')}>
            <input id="acct-webhook-url" type="url" placeholder="https://" required={webhookEnabled} className="rv-field" value={webhookUrl ?? ''} disabled={mutation.isPending}
              onChange={(e) => edit('alert_webhook_url', e.target.value)} />
          </FormField>
          <AlertChannelTest key={JSON.stringify(initial)} channel="webhook" blocked={dirty || mutation.isPending} />
        </AlertChannel>
        <AlertChannel icon={Mail} label={t('settings.accountSecurity.smtp')} enabled={smtpEnabled} toggle={value => edit('alert_smtp_enabled', value)} pending={mutation.isPending}>
          <div className="grid gap-3 sm:grid-cols-2">
            <FormField id="acct-smtp-host" label={t('settings.accountSecurity.alertSmtpHost')}>
              <input id="acct-smtp-host" required={smtpEnabled} className="rv-field" value={smtpHost ?? ''} disabled={mutation.isPending}
                onChange={(e) => edit('alert_smtp_host', e.target.value)} />
            </FormField>
            <FormField id="acct-smtp-port" label={t('settings.accountSecurity.alertSmtpPort')}>
              <input id="acct-smtp-port" className="rv-field" type="number" required min={1} max={65535} inputMode="numeric" value={smtpPort}
                disabled={mutation.isPending} onChange={(e) => edit('alert_smtp_port', e.target.value)} />
            </FormField>
            <FormField id="acct-smtp-from" label={t('settings.accountSecurity.alertSmtpFrom')}>
              <input id="acct-smtp-from" required={smtpEnabled} className="rv-field" value={smtpFrom ?? ''} disabled={mutation.isPending}
                onChange={(e) => edit('alert_smtp_from', e.target.value)} />
            </FormField>
            <FormField id="acct-smtp-to" label={t('settings.accountSecurity.alertSmtpTo')}>
              <input id="acct-smtp-to" required={smtpEnabled} className="rv-field" value={smtpTo ?? ''} disabled={mutation.isPending}
                onChange={(e) => edit('alert_smtp_to', e.target.value)} />
            </FormField>
          </div>
          <AlertChannelTest key={JSON.stringify(initial)} channel="smtp" blocked={dirty || mutation.isPending} />
        </AlertChannel>
      </section>
      {(dirty || mutation.isSuccess || mutation.isError) && (
        <div className="account-save rv-card sticky bottom-3 z-10 flex flex-wrap items-center gap-3">
          {dirty && <>
            <button type="submit" className="rv-btn rv-primary"
              disabled={mutation.isPending}>
              <Save aria-hidden />{t('settings.accountSecurity.save')}
            </button>
            <button type="button" className="rv-btn" onClick={() => { setEdits({}); mutation.reset(); }} disabled={mutation.isPending}>{t('settings.discard')}</button>
            <span className="text-sm text-muted-foreground">{t('settings.dirty')}</span>
          </>}
          {mutation.isSuccess ? <p role="status" className="text-sm text-accent">{t('settings.accountSecurity.saved')}</p> : null}
          {mutation.isError && <RequestError error={mutation.error} />}
        </div>)}
    </form>
  );
}

export function SettingsPage() {
  const { t } = useTranslation('settings');
  const { me } = useSession();
  const boot = getBootConfig();
  const policy = useSecuritySettings();
  return (
    <div className="rv-page account-page mb-5">
      <header className="rv-page-head">
        <div>
          <h1 className="rv-title">{t('title')}</h1>
          <p className="rv-subtitle">{t('settings.subtitle')}</p>
        </div>
        <PageActions parent="settings">
          {canOpenPage('/backup', me, []) && (
            <Link className="rv-btn max-sm:w-full" to="/backup">
              <DatabaseBackup aria-hidden />{t('common:nav.backup')}
            </Link>
          )}
        </PageActions>
      </header>
      <AgentConnectionSettings key={me?.user_id} />
      <CaRotationSettings key={JSON.stringify([me?.user_id, me?.tenant_id])} />
      {policy.isPending ? <p className="account-body" role="status">{t('settings.accountSecurity.loading')}</p>
        : policy.isError ? <div className="account-body">
          <RequestError error={policy.error} retry={() => void policy.refetch()} />
        </div>
        : <SecuritySettingsForm initial={policy.data} />}
      <details className="rv-card">
        <summary className="rv-card-head"><h2><Server aria-hidden />{t('settings.boot.title')}</h2><ChevronDown size={16} aria-hidden /></summary>
        <dl className="account-body account-dl">
          <Row label={t('settings.boot.siteTitle')} value={boot.siteTitle} />
          <Row label={t('settings.boot.apiBasePath')} value={boot.apiBasePath} />
          <Row label={t('secretBasePath')}
            value={boot.secretBasePath ? t('settings.boot.secretConfigured') : t('settings.account.none')} />
        </dl>
      </details>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string | undefined }) {
  return <div><dt>{label}</dt><dd>{value ?? '—'}</dd></div>;
}
