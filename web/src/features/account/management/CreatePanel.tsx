import { useQueryClient } from '@tanstack/react-query';
import { ArrowRight, CheckCircle2, Ticket, UserPlus } from 'lucide-react';
import { useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import { readCsrfToken } from '../../../api/client';
import { Panel, usePanel } from '../../../components/shared/Panel';
import { useSession } from '../../auth/useSession';
import { prepareSetup, setupOperator, type SetupTask } from '../../routes/workspace/receipt';
import { RegistrationForm } from '../RegistrationForm';
import { createInvite, type InviteCreateResponse, type RegisterResponse, type RegistrationMode } from '../api';
import { formatWhen, RequestError } from './shared';
import { WorkspaceSetup } from './WorkspaceSetup';
import { CopyValue, InviteCode } from './InviteCode';

interface Props {
  task: 'account' | 'invite';
  mode: RegistrationMode;
  ttl: number;
  close: () => void;
}

export function CreatePanel({ task, mode, ttl, close }: Props) {
  const { t, i18n } = useTranslation('settings');
  const panel = usePanel(close);
  const navigate = useNavigate();
  const client = useQueryClient();
  const operator = setupOperator(useSession());
  const [owner] = useState(operator);
  const [busy, setBusy] = useState(false);
  const [invite, setInvite] = useState<InviteCreateResponse>();
  const [created, setCreated] = useState<RegisterResponse>();
  const [error, setError] = useState<unknown>();
  const [session] = useState(() => readCsrfToken());
  const sending = useRef(false);
  const account = task === 'account';
  const closed = mode === 'admin_only';

  useLayoutEffect(() => {
    const check = () => { if (session !== readCsrfToken()) close(); };
    window.addEventListener('focus', check);
    window.addEventListener('pagehide', close);
    return () => {
      window.removeEventListener('focus', check);
      window.removeEventListener('pagehide', close);
    };
  }, [session, close]);

  // Keep plaintext exclusively in this dialog, out of query and mutation caches.
  const generate = async () => {
    if (sending.current || invite) return;
    sending.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await createInvite();
      if (session === readCsrfToken()) setInvite(result);
      else close();
      void client.invalidateQueries({ queryKey: ['account', 'invites'] });
    } catch (e) {
      setError(e);
    } finally {
      sending.current = false;
      setBusy(false);
    }
  };
  const startSetup = (task: SetupTask) => {
    if (!created || !operator || owner !== operator || session !== readCsrfToken()) return close();
    const state = prepareSetup(client, operator, created.workspace_id, task);
    if (!state) return close();
    panel.finish(() => {
      if (session === readCsrfToken()) void navigate('/routes', { replace: true, state });
      else close();
    });
  };
  const done = (
    <footer className="rv-panel-foot">
      <button type="button" className="rv-btn rv-primary" onClick={panel.close}>{t('users.done')}</button>
    </footer>
  );
  return (
    <Panel panel={panel} busy={busy} icon={account ? UserPlus : Ticket}
      title={t(account ? 'settings.accountSecurity.registerTitle' : 'settings.accountSecurity.createInvite')}>
      {created ? <>
        <div className="rv-panel-body space-y-4">
          <h3 tabIndex={-1} ref={el => { el?.focus(); }} role="status" className="flex items-center gap-2 font-semibold">
            <CheckCircle2 aria-hidden className="text-accent" />{t('users.created', { email: created.email })}
          </h3>
          <p>{t('users.next')}</p>
          <CopyValue value={created.user_id} label={t('settings.account.userId')} />
          <CopyValue value={created.workspace_id} label={t('settings.account.tenant')} />
          {operator && operator === owner && <WorkspaceSetup operator={operator}
            workspaceId={created.workspace_id} session={session} start={startSetup} />}
        </div>
        {done}
      </> : closed ? <>
        <div className="rv-panel-body">
          <p>{t('users.closed')}</p>
        </div>
        <footer className="rv-panel-foot">
          <button type="button" className="rv-btn" onClick={panel.close}>{t('common:actions.cancel')}</button>
          <button type="button" data-initial-focus className="rv-btn rv-primary"
            onClick={() => panel.finish(() => void navigate('/settings', { replace: true }))}>
            {t('users.changePolicy')}<ArrowRight aria-hidden />
          </button>
        </footer>
      </> : account ? (
        <RegistrationForm admin={{ mode, setBusy, cancel: panel.close, generate: async () => {
          const result = await createInvite();
          void client.invalidateQueries({ queryKey: ['account', 'invites'] });
          return result.code;
        }, success: result => {
          if (session !== readCsrfToken()) return close();
          setCreated(result);
          if (mode === 'invite_only') void client.invalidateQueries({ queryKey: ['account', 'invites'] });
        } }} />
      ) : invite ? <>
        <div className="rv-panel-body space-y-4">
          <InviteCode code={invite.code} id={invite.id} expires={invite.expires_at
            ? formatWhen(invite.expires_at, i18n.language) : t('users.noExpiry')} />
          <p>{t('users.share')}</p>
        </div>
        {done}
      </> : <>
        <div className="rv-panel-body space-y-4">
          <p>{t('users.inviteHint', { ttl })}</p>
          {mode === 'open' && <p className="text-muted-foreground">{t('users.optional')}</p>}
          {error != null && <RequestError error={error} />}
        </div>
        <footer className="rv-panel-foot">
          <button type="button" className="rv-btn" disabled={busy} onClick={panel.close}>{t('common:actions.cancel')}</button>
          <button type="button" className="rv-btn rv-primary" disabled={busy} data-initial-focus
            onClick={() => void generate()}>{t('users.generate')}</button>
        </footer>
      </>}
    </Panel>
  );
}
