import { useQuery } from '@tanstack/react-query';
import { ListFilter } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { apiRequest } from '../../api/request';
import { isApiClientError } from '../../api/client';
import { Panel, usePanel } from '../../components/shared/Panel';
import type { NodeGroupResponse } from './api';

const policy = z.object({
  revision: z.string().uuid().nullable(),
  allow: z.array(z.string()),
  deny: z.array(z.string()),
});

export function GroupSourceEditor({ group, onClose }: { group: NodeGroupResponse; onClose: () => void }) {
  const panel = usePanel(onClose);
  const { t } = useTranslation('nodes');
  const { t: common } = useTranslation('common');
  const [saving, setSaving] = useState(false);
  const [error, fail] = useState('');
  const path = '/api/v1/node-groups/' + encodeURIComponent(group.id) + '/sources';
  const result = useQuery({
    queryKey: ['node-group-sources', group.id],
    queryFn: async () => policy.parse(await apiRequest('GET', path)),
    retry: false, gcTime: 0, refetchOnWindowFocus: false, refetchOnReconnect: false,
  });
  async function submit(form: FormData) {
    if (saving || !result.data || result.isError || result.isFetching) return;
    const entries = (field: string) => String(form.get(field) ?? '').split(/\s+/).filter(Boolean);
    const body = { allow: entries('allow'), deny: entries('deny'), revision: result.data.revision };
    setSaving(true);
    fail('');
    try {
      policy.parse(await apiRequest('PUT', path, { body }));
      panel.close();
    } catch (err) {
      fail(isApiClientError(err) && err.status === 409 ? 'conflict' : 'error');
    } finally { setSaving(false); }
  }
  const busy = saving || result.isFetching;
  return <Panel panel={panel} title={t('sources.title')} subtitle={group.name} icon={ListFilter} busy={saving}>
    <form id="group-sources" className="rv-panel-body space-y-5" onSubmit={e => {
      e.preventDefault(); void submit(new FormData(e.currentTarget));
    }}>
      <p className="text-sm text-muted-foreground">{t('sources.hint')}</p>
      {result.isPending && <p role="status">{t('sources.loading')}</p>}
      {result.data && <fieldset key={result.data.revision} disabled={busy || result.isError} className="space-y-4">
        {(['allow', 'deny'] as const).map(name => <label className="grid gap-2 text-sm" key={name}>
          {t('sources.' + name)}
          <textarea className="rv-field min-h-28 font-mono" rows={4} name={name} spellCheck={false}
            defaultValue={result.data[name].join('\n')} placeholder="192.0.2.0/24" />
        </label>)}
      </fieldset>}
      {(result.isError || error) && <>
        <p role="alert" className="text-danger text-sm">{t('sources.' + (error || 'error'))}</p>
        <button type="button" className="rv-btn" disabled={busy} onClick={() => {
          fail(''); void result.refetch();
        }}>{t('sources.reload')}</button>
      </>}
    </form>
    <footer className="rv-panel-foot">
      <button className="rv-btn" type="button" onClick={panel.close} disabled={saving}>{common('actions.cancel')}</button>
      <button className="rv-btn rv-primary" form="group-sources" type="submit"
        disabled={busy || !result.data || result.isError}>{t('actions.save')}</button>
    </footer>
  </Panel>;
}
