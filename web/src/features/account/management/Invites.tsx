import { ArrowRight, RefreshCw, Ticket } from 'lucide-react';
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useSession } from '../../auth/useSession';
import { listInvites, revokeInvite } from '../api';
import { formatWhen, pageSize, Pager, RequestError } from './shared';

export function Invites({ showSessions }: { showSessions: (id: string) => void }) {
  const { t, i18n } = useTranslation('settings');
  const { me } = useSession();
  const [confirm, setConfirm] = useState('');
  const [offset, setOffset] = useState(0);
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ['account', 'invites', me?.user_id, offset],
    queryFn: () => listInvites(pageSize + 1, offset),
    retry: false,
    gcTime: 0,
  });
  const revoke = useMutation({
    mutationFn: revokeInvite,
    onSuccess: () => {
      setConfirm('');
      return client.invalidateQueries({ queryKey: ['account', 'invites'] });
    },
  });
  const when = (date: string) => formatWhen(date, i18n.language);

  return (
    <section className="rv-card account-invites">
      <header className="rv-card-head">
        <h2><Ticket aria-hidden />{t('settings.accountSecurity.invitesTitle')}</h2>
        <button type="button" className="rv-icon-btn" aria-label={t('common:actions.refresh')}
          onClick={() => void query.refetch()} disabled={query.isFetching}>
          <RefreshCw className={query.isFetching ? 'motion-safe:animate-spin' : ''} aria-hidden />
        </button>
      </header>
      <div className="account-body text-sm">
        {query.isPending ? <p role="status">{t('settings.accountSecurity.loading')}</p>
          : query.isError ? <RequestError error={query.error} />
          : <>
            {revoke.isError && <RequestError error={revoke.error} />}
            {query.data.length === 0 ? (
              <div className="rv-empty">
                <span className="account-policy-icon"><Ticket size={21} aria-hidden /></span>
                <p>{t(offset ? 'common:table.empty' : 'settings.accountSecurity.invitesEmpty')}</p>
              </div>
            ) : (
              <ul className="account-list">
                {query.data.slice(0, pageSize).map(invite => {
                  const used = Boolean(invite.used_by || invite.used_at);
                  const expired = invite.expires_at && Date.parse(invite.expires_at) <= Date.now();
                  return (
                    <li key={invite.id}>
                      <div className="min-w-0 space-y-1">
                        <p className="flex flex-wrap items-center gap-2">
                          <span className="rv-badge" data-invite={used ? 'used' : expired ? 'expired' : 'unused'}>
                            {t(used ? 'settings.accountSecurity.inviteUsed'
                              : expired ? 'users.expired' : 'settings.accountSecurity.inviteUnused')}
                          </span>
                          <code title={t('users.record', { id: invite.id })}>{invite.id.slice(0, 8)}</code>
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {t('settings.accountSecurity.createdAt')} · {when(invite.created_at)}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          {invite.used_at ? t('users.usedAt') + ' · ' + when(invite.used_at)
                            : invite.expires_at ? t('settings.accountSecurity.expiresAt') + ' · ' + when(invite.expires_at)
                            : t('users.noExpiry')}
                        </p>
                      </div>
                      {invite.used_by ? (
                        <button type="button" className="rv-btn" onClick={() => showSessions(invite.used_by!)}>
                          {t('users.viewSessions')}<ArrowRight aria-hidden />
                        </button>
                      ) : !used && (confirm === invite.id ? (
                        <div className="flex flex-wrap gap-2">
                          <button type="button" className="rv-btn rv-danger" disabled={revoke.isPending}
                            onClick={() => revoke.mutate(invite.id)}>{t('users.confirmRevoke')}</button>
                          <button type="button" className="rv-btn" disabled={revoke.isPending}
                            onClick={() => setConfirm('')}>{t('common:actions.cancel')}</button>
                        </div>
                      ) : (
                        <button type="button" className="rv-btn" disabled={revoke.isPending}
                          onClick={() => setConfirm(invite.id)}>{t('settings.accountSecurity.revokeInvite')}</button>
                      ))}
                    </li>
                  );
                })}
              </ul>
            )}
            <Pager offset={offset} length={query.data.length} change={next => { setOffset(next); setConfirm(''); }} />
          </>}
      </div>
    </section>
  );
}
