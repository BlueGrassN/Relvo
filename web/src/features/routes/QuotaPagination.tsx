import { useTranslation } from 'react-i18next';
import { localizedError } from './routeErrors';
import type { QuotaPager } from './useQuotaPagination';

const buttonClass = 'rv-btn text-xs';

export function QuotaPagination({ pager, disabled = false }: { pager: QuotaPager; disabled?: boolean }) {
  const { t } = useTranslation('billing');
  const { t: common } = useTranslation('common');
  const { t: routes } = useTranslation('routes');
  const { list, page, pages, total, error, go } = pager;
  const label = t(`quota.pagination.${list}`);
  return (
    <nav aria-label={label} className="rt-pager">
      <div className="flex flex-wrap items-baseline gap-2">
        <span className="text-sm font-medium">{label}</span>
        {error ? <span role="alert" className="text-danger">{localizedError(error, routes)}</span> : (
          <span role="status" className="text-muted-foreground">
            {total === undefined ? common('table.loading') : common('table.pageInfo', { page, totalPages: pages, total })}
          </span>
        )}
      </div>
      <div className="flex flex-wrap gap-1">
        {pages > 1 ? <>
        <button type="button" className={buttonClass} disabled={disabled || page <= 1}
          onClick={() => go(1)}>{t('quota.pagination.first')}</button>
        <button type="button" className={buttonClass} disabled={disabled || page <= 1}
          onClick={() => go(page - 1)}>{common('table.previousPage')}</button>
        <button type="button" className={buttonClass} disabled={disabled || page >= pages}
          onClick={() => go(page + 1)}>{common('table.nextPage')}</button>
        <button type="button" className={buttonClass} disabled={disabled || page >= pages}
          onClick={() => go(pages)}>{t('quota.pagination.last')}</button>
        </> : null}
        {error || list === 'picker' ? (
          <button type="button" className={buttonClass} disabled={disabled} onClick={pager.reload}>
            {common(error ? 'actions.reload' : 'actions.refresh')}
          </button>
        ) : null}
      </div>
    </nav>
  );
}
