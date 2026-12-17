import { CircleAlert, CircleCheck } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatHostPort } from '../../../lib/hostPort';
import type { Draft } from '../destinations/batch';
import { localizedBodyError } from '../routeErrors';
import type { Receipt } from './model';

export function BatchReceipt({ receipt, drafts }: { receipt: Receipt; drafts: Draft[] }) {
  const { t } = useTranslation('routes');
  const { t: bulk } = useTranslation('bulk');
  return (
    <section tabIndex={-1} role="status" aria-label={t('batch.results')} className="rv-enter space-y-3">
      <h3 className="font-semibold">{bulk('result', { created: receipt.created, total: drafts.length })}</h3>
      {receipt.created > 0 && <p className="text-sm">{t('batch.checkStatus')}</p>}
      {receipt.failed.length > 0 && <p className="rt-info">{bulk('correction')}</p>}
      <ol className="divide-y divide-border">
        {receipt.rows.map(row => {
          const target = drafts[row.index];
          const Icon = row.ok ? CircleCheck : CircleAlert;
          return (
            <li key={target.key} className="flex items-start gap-2 py-2">
              <Icon aria-hidden size={17} className={row.ok ? 'mt-0.5 shrink-0 text-accent' : 'mt-0.5 shrink-0 text-danger'} />
              <div>
                <p className="font-medium">
                  #{row.index + 1} · <bdi>{formatHostPort(target.host, Number(target.port))}</bdi>
                  {target.remark && <> · <bdi>{target.remark}</bdi></>}
                </p>
                <p className={row.ok ? 'text-xs text-muted-foreground' : 'text-xs text-danger'}>
                  {row.ok ? row.route_id ? t('batch.itemOk', { id: row.route_id }) : bulk('created')
                    : row.error ? localizedBodyError(row.error, t) : t('batch.itemFailed')}
                </p>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
