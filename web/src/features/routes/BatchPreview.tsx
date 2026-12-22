import { useTranslation } from 'react-i18next';
import { localizedBodyError } from './routeErrors';
import type { ReviewedBatch } from '../status/batchPreview';

export function BatchPreview({ preview, labels, names }: {
  preview: ReviewedBatch;
  labels?: Readonly<Record<string, string>>;
  names: ReadonlyMap<string, string>;
}) {
  const { t } = useTranslation('status');
  const { t: tr } = useTranslation('routes');
  const format = (values: string[]) => values.map(v => names.get(v) ?? v).join(' · ');
  return <section className="space-y-2 text-sm" data-batch-preview>
    <p role="status" className={preview.allowed ? 'text-muted-foreground' : 'text-danger'}>
      {t(preview.allowed ? 'batch.preview.ready' : 'batch.preview.blocked', {
        total: preview.rows.length, accepted: preview.request.route_ids.length,
      })}
    </p>
    <ul className="space-y-2">
      {preview.rows.map(r => {
        const change = preview.changes.get(r.route_id);
        return <li key={r.route_id} className="rounded-lg border border-border p-3 break-all">
          <strong>{labels?.[r.route_id] ?? r.route_id}</strong>
          {change ? <>
            <p className="text-muted-foreground">{t('batch.preview.before')} · {format(change.before)}</p>
            <p className="text-primary">{t('batch.preview.after')} · {format(change.after)}</p>
            <p className="text-muted-foreground text-xs">{t('batch.preview.affected', { count: change.affected_node_count })}</p>
          </> : <p className="text-danger">{r.error ? localizedBodyError(r.error, (k,o) => tr(k,o)) : t('batch.itemFailed')}</p>}
        </li>;
      })}
    </ul>
  </section>;
}
