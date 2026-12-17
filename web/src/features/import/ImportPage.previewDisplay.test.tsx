import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { describe, expect, it, vi } from 'vitest';
import common from '../../locales/en/common.json';
import copy from '../../locales/en/import.json';
import { buildCreatePayload, emptyRouteForm } from '../routes/routeForm';
import type { ImportPreviewOutcome } from './api';
import { ImportPage } from './ImportPage';
import { createImportPreviewController, previewDisplayRows } from './importPreviewController';

const noTransport = vi.hoisted(() => vi.fn(() => { throw new Error('unexpected transport'); }));
vi.mock('@/app/shellContext', () => ({ useShellContext: () => ({ registerPaletteCommand: vi.fn() }) }));
vi.mock('@/features/auth/useSession', () => ({ useSession: () => ({ me: null }) }));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/lib/utils', () => vi.importActual('../../lib/utils'));
vi.mock('./api', () => ({
  previewImport: noTransport, commitImport: noTransport, listIngressGroups: noTransport, localizedImportError: noTransport,
}));

function preview(): ImportPreviewOutcome {
  const item = (source_index: number) => ({
    ...buildCreatePayload(emptyRouteForm('synthetic-workspace')),
    external_ref: `realm:${source_index}`, metadata: { source_format: 'realm', source_index },
  });
  const target = (host: string, port: number) => ({ host, port, weight: 1, dns_policy: 'prefer_v4' as const, allow_private_lan: false });
  const rows = [
    { index: 0, external_ref: 'realm:0', ok: true, listen: '8000-8002', warnings: [],
      targets: ['2001:db8::2:443', '01.example.invalid:80', '[2001:db8::3]:8443'] },
    { index: 1, external_ref: 'realm:0', ok: false, warnings: [], targets: [] },
    { index: 2, external_ref: 'realm:2', ok: true, listen: '9000', warnings: [], targets: ['192.0.2.5:53'] },
  ];
  return {
    format: 'realm', rows,
    report: { format: 'realm', total: 3, accepted: 2, rejected: 1,
      items: rows.map(({ index, external_ref, ok }) => ({ index, external_ref, ok, warnings: [] })) },
    items: [
      { ...item(0), listen_ip_override: '2001:db8::1', listen_port_start: 8000, listen_port_end: 8002,
        targets: [target('2001:db8::2', 443), target('01.example.invalid', 80), target('[2001:db8::3]', 8443)] },
      { ...item(2), listen_ip_override: '192.0.2.4', listen_port_start: 9000, listen_port_end: 9000,
        targets: [target('192.0.2.5', 53)] },
    ],
  };
}

describe('import preview endpoint labels', () => {
  it('shows the same mapped endpoints in the table and highlight without editing the response', async () => {
    const data = preview();
    const original = structuredClone(data);
    const controller = createImportPreviewController({ previewImport: async () => data, commitImport: noTransport });
    controller.updatePlacement({ workspaceId: 'synthetic-workspace' });
    await controller.selectFile(new File([], 'synthetic.toml'));
    await controller.runPreview();
    const i18n = createInstance();
    await i18n.init({ lng: 'en', resources: { en: { common, import: copy } } });
    const html = renderToStaticMarkup(<I18nextProvider i18n={i18n}><ImportPage controller={controller} /></I18nextProvider>);
    const table = html.match(/<tbody\b[^>]*>([\s\S]*?)<\/tbody>/)?.[1];
    const targets = '[2001:db8::2]:443, 01.example.invalid:80, [2001:db8::3]:8443';
    expect(table).toContain('>[2001:db8::1]:8000-8002</td>');
    expect(table).toContain(`>${targets}</td>`);
    expect(table).toContain('>192.0.2.4:9000</td>');
    expect(html).toContain(`1: ${copy.previewTable.accepted} [2001:db8::1]:8000-8002 → ${targets} [realm:0]`);
    expect(html).toContain(`2: ${copy.previewTable.rejected} — → — [realm:0]`);
    expect(html).toContain(`3: ${copy.previewTable.accepted} 192.0.2.4:9000 → 192.0.2.5:53 [realm:2]`);
    expect(data).toStrictEqual(original);
    expect(noTransport).not.toHaveBeenCalled();
  });

  it.each(['generic_csv', 'generic_json'] as const)('maps %s limits to the correct accepted row after a rejection', format => {
    const data = preview();
    data.format = data.report.format = format;
    for (const [position, index] of [0, 2].entries()) data.items[position].metadata = { source_format: format, source_index: index };
    data.items[1].traffic_limit_bytes = 4096;
    data.items[1].bandwidth_up_bps = 10_000_000;
    data.items[1].bandwidth_down_bps = 0;
    data.items[1].expires_at = '2035-01-01T00:00:00Z';
    const original = structuredClone(data);
    const rows = previewDisplayRows(data, format);
    expect(rows[1].limits).toBeUndefined();
    expect(rows[2].limits).toEqual({ traffic: 4096, up: 10_000_000, down: 0, expires: '2035-01-01T00:00:00Z' });
    expect(data).toStrictEqual(original);
  });

  it('falls back for the entire preview if even the last source cannot be proven', () => {
    const data = preview();
    data.items[1].metadata = { source_format: 'realm', source_index: 1 };
    expect(previewDisplayRows(data, 'realm')).toBe(data.rows);
    Object.defineProperty(data.items[1], 'metadata', { get() { throw new Error('unreadable'); } });
    expect(previewDisplayRows(data, 'realm')).toBe(data.rows);
  });

  it('keeps default listeners and never brackets a literal twice', () => {
    const data = preview();
    delete data.items[0].listen_ip_override;
    data.items[1].listen_ip_override = '[2001:db8::4]';
    const rows = previewDisplayRows(data, 'realm');
    expect(rows.map((row) => row.listen)).toEqual(['8000-8002', undefined, '[2001:db8::4]:9000']);
    expect(rows[0].targets[0]).toBe('[2001:db8::2]:443');
  });

  it('does not guess when fields are malformed or the projected values disagree', () => {
    const data = preview();
    data.items[0].listen_ip_override = 'not:an:ip';
    data.items[0].targets[0].port = 443.5;
    data.rows[0].targets[0] = '2001:db8::2:443.5';
    data.rows[2].listen = '9001';
    expect(previewDisplayRows(data, 'realm')).toEqual(data.rows);
    const reordered = preview();
    reordered.rows[0].listen = 'custom';
    reordered.items[0].targets.reverse();
    expect(previewDisplayRows(reordered, 'realm')[0]).toEqual(reordered.rows[0]);
  });
});
