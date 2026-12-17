import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Building2 } from 'lucide-react';
import { useLayoutEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation, useNavigate } from 'react-router';
import { useSession } from '../../auth/useSession';
import { RoutesPage } from '../RoutesPage';
import { currentOperator, readSetup, retireSetup, setupOperator } from './receipt';

export function WorkspaceRoutes() {
  const location = useLocation();
  const session = useSession();
  const operator = setupOperator(session);
  const ticket: unknown = location.state?.workspaceSetup;
  if (ticket === undefined) return <RoutesPage />;
  return <FromAccount key={JSON.stringify([location.key, operator])} ticket={ticket}
    operator={operator} hasOwn={!!session.me?.tenant_id} />;
}

function FromAccount({ operator, ticket, hasOwn }: { operator: string | null; ticket: unknown; hasOwn: boolean }) {
  const { t } = useTranslation('billing');
  const client = useQueryClient();
  const navigate = useNavigate();
  const [receipt] = useState(() => readSetup(client, operator, ticket));
  // Retire on commit, not in the lazy initializer (Strict Mode replays it).
  useLayoutEffect(() => { retireSetup(client, ticket); }, [ticket, client]);
  const back = <button type="button" className="rv-btn" data-return-workspace
    onClick={() => void navigate('/routes', { replace: true, state: null })}>
    <ArrowLeft aria-hidden />{t(hasOwn ? 'setup.returnOwn' : 'setup.returnDefault')}
  </button>;
  if (!receipt || !operator || !currentOperator(client, operator)) return (
    <div className="rv-page space-y-3">
      <h1 className="rv-title">{t('setup.expired')}</h1>
      <p role="alert">{t('setup.retry')}</p>
      {back}
    </div>
  );
  return (
    <RoutesPage workspaceId={receipt.workspaceId} setup={{
      task: receipt.task, current: () => currentOperator(client, operator),
      banner: <section className="rv-card flex flex-wrap items-center gap-3 p-4 rv-enter" data-account-workspace>
        <Building2 aria-hidden className="text-accent" />
        <div className="min-w-0 flex-1">
          <h2 className="font-semibold">{t('setup.account')}</h2>
          <code className="break-all text-sm">{receipt.workspaceId}</code>
          <p className="text-xs text-muted-foreground">{t('setup.scope')}</p>
        </div>
        {back}
      </section>,
    }} />
  );
}
