import { PageActions } from '../../app/PageActions';
import { ArrowRight, ShieldCheck, Ticket, UserPlus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { Invites } from './management/Invites';
import { RequestError, useSecuritySettings } from './management/shared';
import { SessionSearch } from './management/SessionSearch';
import { CreatePanel } from './management/CreatePanel';
import './management/account.css';

const modes = { admin_only: 'modeAdminOnly', open: 'modeOpen', invite_only: 'modeInviteOnly' };

export function UsersPage() {
  const { t } = useTranslation('settings');
  const [search, setSearch] = useSearchParams();
  const [selected, setSelected] = useState({ id: '', version: 0 });
  const policy = useSecuritySettings();
  const mode = policy.isSuccess ? policy.data.registration_mode : null;
  const task = search.get('new');
  const open = (type: 'account' | 'invite') => setSearch({ new: type }, { replace: true });
  const showSessions = (id: string) => {
    setSelected(current => ({ id, version: current.version + 1 }));
    requestAnimationFrame(() => document.getElementById('session-search')?.focus());
  };

  return (
    <div className="rv-page account-page">
      <header className="rv-page-head">
        <div>
          <h1 className="rv-title">{t('common:nav.users')}</h1>
          <p className="rv-subtitle">{t('users.subtitle')}</p>
        </div>
        <PageActions parent="users">
          {mode === 'admin_only' ? (
            <Link className="rv-btn rv-primary" to="/settings">{t('users.changePolicy')}<ArrowRight aria-hidden /></Link>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" className="rv-btn" aria-haspopup="dialog" disabled={!mode}
                onClick={() => open('invite')}>
                <Ticket aria-hidden />{t('settings.accountSecurity.createInvite')}
              </button>
              <button type="button" className="rv-btn rv-primary" aria-haspopup="dialog" disabled={!mode}
                onClick={() => open('account')}>
                <UserPlus aria-hidden />{t('settings.accountSecurity.registerTitle')}
              </button>
            </div>
          )}
        </PageActions>
      </header>
      <section className="rv-card account-policy">
        {policy.isPending ? <p role="status">{t('settings.accountSecurity.loading')}</p>
          : policy.isError ? <RequestError error={policy.error} retry={() => void policy.refetch()} />
          : mode ? <>
            <div className="account-policy-icon"><ShieldCheck size={23} aria-hidden /></div>
            <div className="min-w-0">
              <h2>{t('settings.accountSecurity.registrationMode')}
                <span className="rv-badge">{t('settings.accountSecurity.' + modes[mode])}</span>
              </h2>
              <p>{t('users.mode.' + mode)}</p>
            </div>
            {mode !== 'admin_only' && (
              <Link to="/settings">{t('users.changePolicy')}<ArrowRight size={16} aria-hidden /></Link>
            )}
          </> : null}
      </section>
      <div className="account-grid">
        <Invites showSessions={showSessions} />
        <SessionSearch key={selected.version} selected={selected.id} />
      </div>
      {mode && policy.data && (task === 'account' || task === 'invite') &&
        <CreatePanel key={task} task={task} mode={mode} ttl={policy.data.invite_ttl_hours}
          close={() => setSearch({}, { replace: true })} />}
    </div>
  );
}
