import { useTranslation } from 'react-i18next';
import type { MemberIngress } from './memberIngress';

export function IngressPages({ source, reset }: { source: MemberIngress; reset?: () => void }) {
  const { t } = useTranslation('routes');
  const { reason, retry } = source;
  const pager = source.pager ?? source.policyPager;
  const label = source.policyPager ? t('billing:quota.pagination.policies') : t('portal.reuse.label');
  const go = (page: number) => {
    reset?.();
    pager?.go(page);
  };
  return <>
    {reason && <p aria-live="polite" role={reason === 'loading' ? undefined : 'status'}>
      {reason === 'readError' ? t('billing:setup.failed') : reason === 'noIngress' && !pager
        ? t('billing:setup.unavailable') : t('portal.reuse.' + reason)}
    </p>}
    {retry && <button type="button" className="rv-btn" onClick={retry}>{t('drawer.retry')}</button>}
    {pager && <nav aria-label={label} className="flex flex-wrap items-center gap-2 mt-2">
      {source.policyPager && <span className="text-sm">{label}</span>}
      <button type="button" className="rv-btn" disabled={pager.page <= 1} onClick={() => go(pager.page - 1)}>
        {t('portal.pagination.previous')}
      </button>
      <span className="text-sm">{pager.page} / {pager.pages}</span>
      <button type="button" className="rv-btn" disabled={pager.page >= pager.pages} onClick={() => go(pager.page + 1)}>
        {t('portal.pagination.next')}
      </button>
    </nav>}
  </>;
}
