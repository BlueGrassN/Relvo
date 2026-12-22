import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { useTranslation } from 'react-i18next';
import { listenPorts } from '../routes/billing';
import { usePortExport } from '../routes/portExport';
import type { RouteResponse } from '../routes/routesApi';

export function downloadPortTable(rows: RouteResponse[], addresses: Map<string, string | null>): void {
  const lines = rows.map((r) => {
    const addr = addresses.get(r.id) ?? '';
    const port = listenPorts(r);
    return [r.remark, addr, port, r.protocol, r.lifecycle_state].map(field => String(field ?? '').replace(/[\t\n\r]/g, ' ')).join('\t');
  });
  const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'relvo-ports.txt';
  a.click();
  URL.revokeObjectURL(url);
}

export function OpenFromOverview({ start }: { start: () => void }) {
  const [query, setQuery] = useSearchParams();
  const handled = useRef(false);
  useEffect(() => {
    if (query.get('create') !== '1') {
      handled.current = false;
      return;
    }
    if (handled.current) return;
    handled.current = true;
    const next = new URLSearchParams(query);
    next.delete('create');
    setQuery(next, { replace: true });
    start();
  }, [query, setQuery, start]);
  return null;
}

export function useWorkspacePorts(workspace: string | undefined, view: object, current: () => boolean, enabled: boolean) {
  const { t } = useTranslation('routes');
  const run = usePortExport(workspace, current);
  const [notice, setNotice] = useState<{ view: object; key: string; failed: boolean } | null>(null);
  const submit = async (format: 'copy' | 'csv') => {
    if (!workspace || !enabled || !current()) return;
    setNotice(null);
    try {
      const outcome = await run(format);
      if (!current() || format === 'csv' || !outcome) return;
      const failed = outcome === 'empty';
      setNotice({ view, failed, key: failed ? 'portal.pagination.noAddress' : 'actions.copied' });
    } catch {
      if (current()) setNotice({ view, failed: true, key: 'portal.pagination.exportFailed' });
    }
  };
  return {
    actions: enabled && workspace && <>
      <button className="rv-btn" type="button" data-all-ports="copy" onClick={() => void submit('copy')}>
        {t('portal.pagination.copyWorkspace')}
      </button>
      <button className="rv-btn" type="button" data-all-ports="csv" onClick={() => void submit('csv')}>
        {t('portal.pagination.exportWorkspace')}
      </button>
    </>,
    notice: enabled && notice?.view === view && <p role={notice.failed ? 'alert' : 'status'}
      className={notice.failed ? 'text-danger' : 'text-accent'}>{t(notice.key)}</p>,
  };
}
