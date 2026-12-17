import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, RefreshCw } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { readCsrfToken } from '../../../api/client';
import { canSetupWorkspace, type SetupTask } from '../../routes/workspace/receipt';
import { readWorkspaceAccess } from '../workspaceAccess';

interface Scope {
  operator: string;
  workspaceId: string;
  session?: string;
}

function useWorkspaceRead(task: SetupTask, { operator, workspaceId, session }: Scope) {
  const client = useQueryClient();
  const current = () => session === readCsrfToken() && canSetupWorkspace(client, operator, workspaceId);
  const query = useQuery({
    queryKey: ['account', 'workspace-read', operator, workspaceId, task],
    queryFn: async ({ signal }) => {
      // Avoid starting a read if this receipt has already unmounted.
      await Promise.resolve();
      if (signal.aborted || !current()) return 'expired';
      const bounded = AbortSignal.any([signal, AbortSignal.timeout(10_000)]);
      const result = await readWorkspaceAccess(task, workspaceId, bounded);
      return current() ? result : 'expired';
    },
    gcTime: 0,
    retry: false,
    refetchOnMount: 'always',
    refetchOnWindowFocus: false,
  });
  const status = query.isPending || query.isFetching ? 'pending'
    : query.isSuccess && !query.isPlaceholderData ? query.data : 'unavailable';
  return { status, retry: () => void query.refetch() };
}

export function WorkspaceSetup({ start, ...scope }: Scope & { start: (task: SetupTask) => void }) {
  const { t } = useTranslation('settings');
  const grant = useWorkspaceRead('grant', scope);
  const rule = useWorkspaceRead('rule', scope);
  const checks = [grant, rule];
  if (checks.some(check => check.status === 'expired')) {
    return <p className="text-sm" role="alert">{t('users.setupExpired')}</p>;
  }
  const denied = grant.status === 'denied' ? rule.status === 'denied' ? 'setupDenied' : 'grantDenied'
    : rule.status === 'denied' ? 'ruleDenied' : null;
  const failed = checks.filter(check => check.status === 'unavailable');
  return (
    <section className="space-y-2 text-sm" aria-live="polite" data-workspace-check>
      {checks.some(check => check.status === 'pending') && <p>{t('users.checkingAccess')}</p>}
      {denied && <p data-access-denied>{t('users.' + denied)}</p>}
      {failed.length > 0 && <p className="flex flex-wrap items-center gap-2">
        {t('users.setupFailed')}
        <button type="button" className="rv-btn" data-retry-access onClick={() => failed.forEach(check => check.retry())}>
          <RefreshCw aria-hidden />{t('users.retryAccess')}
        </button>
      </p>}
      {checks.some(check => check.status === 'allowed') && <>
        <p className="text-muted-foreground">{t('users.setup')}</p>
        <div className="flex flex-wrap gap-2">
          {grant.status === 'allowed' && <button type="button" className="rv-btn" data-setup="grant" onClick={() => start('grant')}>
            {t('users.grant')}<ArrowRight aria-hidden />
          </button>}
          {rule.status === 'allowed' && <button type="button" className="rv-btn" data-setup="rule" onClick={() => start('rule')}>
            {t('users.firstRule')}<ArrowRight aria-hidden />
          </button>}
        </div>
      </>}
    </section>
  );
}
