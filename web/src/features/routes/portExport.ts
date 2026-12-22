import { useLayoutEffect, useRef } from 'react';
import { apiRequest } from '../../api/request';
import { getBootConfig } from '@/lib/boot';
import { copyText } from './copyFeedback';

export interface PortTableRow { route_id: string; remark: string; external_ref?: string | null; protocol: string; host: string; port_start: number; port_end: number }

function csvEscape(field: string): string {
  const trimmed = field.replace(/^[ \t]+/, '');
  const value = /^[=+\-@|%\t\r]/.test(trimmed) ? `'${field}` : field;
  return value.includes(',') || value.includes('"') || value.includes('\n') || value.includes('\r') ? `"${value.replaceAll('"', '""')}"` : value;
}
/** RFC 4180 CSV with the same columns as the server export. */
export function portTableCsv(rows: readonly PortTableRow[]): string {
  return ['route_id,remark,protocol,host,port_start,port_end', ...rows.map((r) => [r.route_id, r.remark, r.protocol, r.host, String(r.port_start), String(r.port_end)].map(csvEscape).join(','))].join('\n') + '\n';
}
/** Deduped host:port lines from GeoDNS-preferred server rows. */
export function copyAddressesText(rows: readonly PortTableRow[]): string {
  const seen = new Set<string>();
  const lines: string[] = [];
  for (const r of rows) {
    const ports = r.port_end === r.port_start ? String(r.port_start) : r.port_start + '-' + r.port_end;
    const line = r.host.includes(':') && !r.host.startsWith('[') ? `[${r.host}]:${ports}` : `${r.host}:${ports}`;
    if (!seen.has(line)) { seen.add(line); lines.push(line); }
  }
  return lines.join('\n');
}
function fetchPortTableJson(signal: AbortSignal, workspaceId?: string): Promise<{ rows: PortTableRow[]; total: number }> {
  return apiRequest('GET', '/api/v1/routes/export-port-table', { signal, params: { query: { fmt: 'json', workspace_id: workspaceId } } });
}
async function fetchPortTableCsvText(signal: AbortSignal, workspaceId?: string): Promise<string> {
  const { secretBasePath, apiBasePath } = getBootConfig();
  const apiPrefix = apiBasePath === '/' ? '' : apiBasePath;
  const params = new URLSearchParams({ fmt: 'csv' });
  if (workspaceId) params.set('workspace_id', workspaceId);
  const response = await fetch(`${secretBasePath}${apiPrefix}/routes/export-port-table?${params}`, { signal, credentials: 'include' });
  if (!response.ok || !/^text\/csv(?:;|$)/i.test(response.headers.get('content-type') ?? '')) throw new Error(`export csv ${response.status}`);
  return response.text();
}
function downloadText(filename: string, text: string, mime: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = filename; anchor.click(); URL.revokeObjectURL(url);
}
type ExportFormat = 'copy' | 'json' | 'csv';

// A response can arrive after the operator has switched accounts or workspaces.
// Cancel the read and also guard the side effect when the transport cannot abort.
export function usePortExport(workspaceId?: string, ownsView: () => boolean = () => true) {
  const request = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => request.current?.abort(), [workspaceId]);
  return async (format: ExportFormat) => {
    if (!ownsView()) return;
    request.current?.abort();
    const read = new AbortController();
    request.current = read;
    const { signal } = read;
    const current = () => !signal.aborted && ownsView();
    try {
      if (format === 'csv') {
        const csv = await fetchPortTableCsvText(signal, workspaceId);
        if (current()) downloadText('port-table.csv', csv, 'text/csv;charset=utf-8');
        return;
      }
      const { rows, total } = await fetchPortTableJson(signal, workspaceId);
      if (!current()) return;
      if (!Array.isArray(rows) || rows.length !== total) throw new Error('Incomplete port table');
      if (format === 'json') {
        downloadText('port-table.json', JSON.stringify({ rows, total }, null, 2), 'application/json');
        return;
      }
      if (!rows.length || rows.some(row => !row.host || ['0.0.0.0', '::', '[::]'].includes(row.host))) return 'empty';
      await copyText(copyAddressesText(rows), current);
      if (current()) return 'copied';
    } catch (error) {
      if (current()) throw error;
    }
  };
}
