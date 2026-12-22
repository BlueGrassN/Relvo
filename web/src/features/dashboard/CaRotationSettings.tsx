import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw, ShieldCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { apiRequest } from '../../api/request';
import { canManageSecurity } from '../auth/access';
import { useSession } from '../auth/useSession';
import { RequestError } from '../account/management/shared';

const path = '/api/v1/security/ca';
const next = { stable: 'prepare', preparing: 'activate', renewing: 'complete' } as const;
interface Rotation {
  phase: keyof typeof next;
  generation: string;
  active_sha256: string;
  secondary_sha256: string | null;
  enrolled: number;
  waiting: string[];
}

function checkedRotation(value: Rotation) {
  if (!value || !Object.hasOwn(next, value.phase)
    || typeof value.generation !== 'string' || typeof value.active_sha256 !== 'string'
    || (value.secondary_sha256 != null && typeof value.secondary_sha256 !== 'string')
    || !Number.isSafeInteger(value.enrolled) || value.enrolled < 0
    || !Array.isArray(value.waiting) || value.waiting.some(id => typeof id !== 'string')) {
    throw new Error('Invalid certificate rotation status');
  }
  return value;
}

export function CaRotationSettings() {
  const { t } = useTranslation('settings');
  const { me, status, error } = useSession();
  const queryKey = ['settings', 'ca', me?.user_id, me?.tenant_id] as const;
  const enabled = status === 'authenticated' && !error && canManageSecurity(me);
  const client = useQueryClient();
  const [confirmGeneration, setConfirmGeneration] = useState<string>();
  const result = useQuery({
    queryKey,
    enabled,
    queryFn: () => apiRequest<Rotation>('GET', path).then(checkedRotation),
    retry: false,
    refetchInterval: query => query.state.data?.waiting.length ? 5000 : false,
  });
  const mutation = useMutation({
    mutationFn: ({ phase, generation }: Rotation) =>
      apiRequest<Rotation>('POST', path, { body: { action: next[phase], generation } }).then(checkedRotation),
    onSuccess: value => client.setQueryData(queryKey, value),
    onSettled: () => {
      setConfirmGeneration(undefined);
      void client.invalidateQueries({ queryKey });
    },
  });
  if (!enabled) return null;
  const data = result.data;
  const busy = result.isFetching || mutation.isPending;
  return <section className="rv-card" id="ca-settings">
    <header className="rv-card-head">
      <h2><ShieldCheck aria-hidden />{t('sections.ca')}</h2>
      <button type="button" className="rv-btn" disabled={busy} onClick={() => {
        mutation.reset();
        setConfirmGeneration(undefined);
        void result.refetch();
      }}><RefreshCw aria-hidden />{t('rotation.refresh')}</button>
    </header>
    <div className="account-body">
      {result.isPending && <p role="status">{t('settings.accountSecurity.loading')}</p>}
      {result.isError && <RequestError error={result.error} />}
      {mutation.isError && <RequestError error={mutation.error} />}
      {data && <>
        <p role="status">{t('rotation.' + data.phase, { total: data.enrolled })}</p>
        <dl className="account-dl text-sm">
          <dt>{t('rotation.active')}</dt>
          <dd className="font-mono wrap-anywhere">{data.active_sha256}</dd>
          {data.secondary_sha256 && <>
            <dt>{t(data.phase === 'preparing' ? 'rotation.upcoming' : 'rotation.previous')}</dt>
            <dd className="font-mono wrap-anywhere">{data.secondary_sha256}</dd>
          </>}
        </dl>
        {data.waiting.length > 0 ? <details>
          <summary className="cursor-pointer">{t('rotation.waiting', { pending: data.waiting.length })}</summary>
          <p className="text-sm text-muted-foreground">{t('rotation.offline')}</p>
          <ul className="text-sm font-mono wrap-anywhere">
            {data.waiting.map(id => <li key={id}>{id}</li>)}
          </ul>
        </details> : confirmGeneration === data.generation ? <>
          <p className="text-sm" role="alert">{t('rotation.warn_' + next[data.phase])}</p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="rv-btn rv-primary" disabled={busy || result.isError}
              onClick={() => mutation.mutate(data)}>{t('rotation.confirm')}</button>
            <button type="button" className="rv-btn" disabled={mutation.isPending}
              onClick={() => setConfirmGeneration(undefined)}>{t('settings.discard')}</button>
          </div>
        </> : <button type="button" className="rv-btn w-fit" disabled={busy || result.isError}
          onClick={() => { mutation.reset(); setConfirmGeneration(data.generation); }}>
          {t('rotation.' + next[data.phase])}
        </button>}
      </>}
    </div>
  </section>;
}
