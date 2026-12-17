import { useTranslation } from 'react-i18next';
import type { Conflict } from './scheduleDraft';

const fieldNames: Record<string, string> = {
  interval_secs: 'intervalSeconds', keep_last: 'keepLast', run_on_start: 'runOnStart',
  enabled: 'enabled', chat_id: 'tg.chatId', api_base: 'tg.apiBase',
  endpoint: 's3.endpoint', bucket: 's3.bucket', prefix: 's3.prefix', region: 's3.region',
  access_key_id: 's3.accessKeyId', path_style: 's3.pathStyle',
  base_url: 'webdav.baseUrl', username: 'webdav.username', allow_http: 'webdav.allowHttp',
};
const names = { scheduler: 'title', telegram: 'tg.title', webdav: 'webdav.title', s3: 's3.title' };

export function ScheduleConflicts({ conflicts, busy, resolve }: {
  conflicts: Conflict[];
  busy: boolean;
  resolve: (choice: 'server' | 'local') => void;
}) {
  const { t } = useTranslation('backup');
  return (
    <div role="alert" className="bk-message bg-danger/10 space-y-2 rv-enter" id="bk-conflicts">
      <p className="font-medium text-danger">{t('schedule.conflicts')}</p>
      <ul className="space-y-1">
        {conflicts.map(({ section, field, remote }) => (
          <li key={section + field}>
            {t('schedule.' + names[section])} · {t('schedule.' + fieldNames[field])}
            {section === 'scheduler' && <> · {t('schedule.remote', { value: typeof remote === 'boolean' ? t(remote ? 'schedule.on' : 'schedule.off') : remote })}</>}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        <button type="button" id="bk-use-server" className="rv-btn" disabled={busy}
          onClick={() => resolve('server')}>{t('schedule.useServer')}</button>
        <button type="button" id="bk-use-local" className="rv-btn" disabled={busy}
          onClick={() => resolve('local')}>{t('schedule.useLocal')}</button>
      </div>
    </div>
  );
}
