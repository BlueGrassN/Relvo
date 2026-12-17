import { BookOpenText, RefreshCw } from 'lucide-react';
import { Panel, usePanel } from '../../../components/shared/Panel';
import { useTranslation } from 'react-i18next';
import { LOG_LEVELS, LOG_LIMITS, LOG_WINDOWS, type createRingLogViewer, type RingLogView } from './ringLog';

const field = 'rv-field mt-1';

type Props = {
  viewer: ReturnType<typeof createRingLogViewer>;
  view: RingLogView;
};

export function RingLogDialog({ viewer, view }: Props) {
  const { t, i18n } = useTranslation('nodes');
  const { node, filters, result } = view;
  const panel = usePanel(viewer.close);
  return (
    <Panel wide panel={panel} title={t('log.title')} subtitle={node.name} icon={BookOpenText}>
      <div className="rv-panel-body net-body">
        <p className="mb-2 font-mono text-xs text-muted-foreground">{node.id}</p>
        <p className="mb-4 text-muted-foreground">{t('log.hint')}</p>
        <form className="mb-4 grid items-end gap-3 text-xs sm:grid-cols-2 md:grid-cols-4"
          onSubmit={(event) => { event.preventDefault(); void viewer.load(view); }}>
          <label>{t('log.level')}
            <select className={field} value={filters.level} onChange={(event) => viewer.filter(view, { level: event.target.value })}>
              <option value="">{t('log.allLevels')}</option>
              {LOG_LEVELS.map((level) => <option key={level} value={level}>{t(`log.levels.${level}`)}</option>)}
            </select>
          </label>
          <label>{t('log.window')}
            <select className={field} value={filters.minutes}
              onChange={(event) => viewer.filter(view, { minutes: Number(event.target.value) })}>
              {LOG_WINDOWS.map((minutes) => <option key={minutes} value={minutes}>{t(`log.windows.${minutes}`)}</option>)}
            </select>
          </label>
          <label>{t('log.limit')}
            <select className={field} value={filters.limit}
              onChange={(event) => viewer.filter(view, { limit: Number(event.target.value) })}>
              {LOG_LIMITS.map((limit) => <option key={limit} value={limit}>{limit}</option>)}
            </select>
          </label>
          <button type="submit" disabled={result.status === 'loading'}
            className="rv-btn rv-primary">
            <RefreshCw aria-hidden className={result.status === 'loading' ? 'animate-spin' : undefined} />
            {t(result.status === 'ready' ? 'log.refresh' : 'log.fetch')}
          </button>
        </form>
        {result.status === 'loading' ? <p role="status">{t('log.loading')}</p> : null}
        {result.status === 'failed' ? <p role="alert" className="text-sm text-danger">{t(result.errorKey)}</p> : null}
        {result.status === 'ready' ? (
          result.entries.length === 0 ? <p role="status">{t('log.empty')}</p> : (
            <>
              <p role="status" className="text-xs text-muted-foreground">{t('log.count', { count: result.entries.length })}</p>
              <ol className="rv-enter mt-2 max-h-[50dvh] divide-y divide-border overflow-auto rounded-xl border border-border bg-background text-xs">
                {result.entries.map((entry, index) => (
                  <li key={index} className="space-y-1 px-3 py-2">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground">
                      <time dateTime={entry.timestamp}>{new Date(entry.timestamp).toLocaleString(i18n.language)}</time>
                      <span className={entry.level === 'error' ? 'font-semibold text-danger'
                        : entry.level === 'warn' ? 'font-semibold text-warning' : 'font-medium'}>
                        {t(`log.levels.${entry.level}`)}
                      </span>
                      <bdi className="break-all font-mono">{entry.target}</bdi>
                    </div>
                    <bdi className="block whitespace-pre-wrap break-all font-mono">{entry.message}</bdi>
                  </li>
                ))}
              </ol>
            </>
          )
        ) : null}
      </div>
    </Panel>
  );
}
