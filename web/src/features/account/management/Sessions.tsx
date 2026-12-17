import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ME_QUERY_KEY, useSession } from '../../auth/useSession';
import { listSessions, revokeAllSessions, revokeSession } from '../api';
import { formatWhen, Pager, pageSize, RequestError } from './shared';

export function Sessions({ userId }: { userId: string }) {
  const { t, i18n } = useTranslation('settings');
  const { me } = useSession();
  const client = useQueryClient();
  const [offset, setOffset] = useState(0);
  const [confirm, setConfirm] = useState<string | null>(null);
  const own = userId === me?.user_id.toLowerCase();
  const key = ['account', 'sessions', me?.user_id, userId];
  const query = useQuery({
    queryKey: [...key, offset],
    queryFn: () => listSessions(userId, pageSize + 1, offset),
    retry: false,
    gcTime: 0,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => id === 'all' ? revokeAllSessions(userId) : revokeSession(id),
    onSuccess: async () => {
      setConfirm(null);
      if (own) {
        // /auth/me is the only reliable way to know if this browser was revoked.
        await client.invalidateQueries({ queryKey: ME_QUERY_KEY });
        if (client.getQueryState(ME_QUERY_KEY)?.status !== 'success') return;
      }
      setOffset(0);
      await client.invalidateQueries({ queryKey: key });
    },
  });
  if (query.isPending) return <p role="status">{t('settings.accountSecurity.loading')}</p>;
  if (query.isError) return <RequestError error={query.error} retry={() => void query.refetch()} />;
  const actions = (id: string) => (
    <div className="flex flex-wrap items-center gap-2">
      {confirm === id ? <>
        <button type="button" className="rv-btn rv-danger" disabled={revoke.isPending}
          onClick={() => revoke.mutate(id)}>
          {t(id === 'all' ? 'settings.accountSecurity.revokeAllConfirm' : 'settings.accountSecurity.confirmRevoke')}
        </button>
        <button type="button" className="rv-btn" disabled={revoke.isPending}
          onClick={() => setConfirm(null)}>{t('settings.accountSecurity.cancel')}</button>
      </> : (
        <button type="button" className={id === 'all' ? 'rv-btn rv-danger' : 'rv-btn'}
          disabled={revoke.isPending} onClick={() => setConfirm(id)}>
          {t(id === 'all' ? 'settings.accountSecurity.revokeAll' : 'settings.accountSecurity.revoke')}
        </button>
      )}
    </div>
  );
  return (
    <div className="space-y-4 text-sm">
      {revoke.isSuccess && <p role="status" className="text-accent">{t('users.revoked')}</p>}
      {revoke.isError && <RequestError error={revoke.error} />}
      {!query.data.length ? <p role="status">{t('settings.accountSecurity.sessionsEmpty')}</p> : <>
        <ul className="account-list">
          {query.data.slice(0, pageSize).map((session) => (
            <li key={session.id}>
              <div className="min-w-0">
                <p className="font-medium">
                  {t('settings.accountSecurity.createdAt')} · {formatWhen(session.created_at, i18n.language)}
                </p>
                <p className="text-xs text-muted-foreground">
                  {t('settings.accountSecurity.expiresAt')} · {formatWhen(session.expires_at, i18n.language)}
                  {' · '}{session.auth_method === 'cookie-session' ? t('users.browser') : session.auth_method}
                </p>
                <details className="mt-1 text-xs text-muted-foreground">
                  <summary className="cursor-pointer">{t('users.sessionId')}</summary>
                  <code className="account-id">{session.id}</code>
                </details>
              </div>
              {actions(session.id)}
            </li>
          ))}
        </ul>
        <div className="flex flex-wrap items-center gap-3 border-t border-border pt-4">
          {actions('all')}
          <p className="text-xs text-muted-foreground">
            {t(own ? 'settings.accountSecurity.revokeAllNote' : 'users.forceNote')}
          </p>
        </div>
      </>}
      <Pager offset={offset} length={query.data.length} change={(next) => { setConfirm(null); setOffset(next); }} />
    </div>
  );
}
