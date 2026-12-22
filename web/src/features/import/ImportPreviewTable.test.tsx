import { createInstance } from 'i18next';
import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import enCommon from '../../locales/en/common.json';
import en from '../../locales/en/import.json';
import zhCommon from '../../locales/zh/common.json';
import zh from '../../locales/zh/import.json';
import type { RouteCreateRequest } from './api';
import { ImportPage } from './ImportPage';
import { ImportPreviewTable, type ImportPreviewTableProps } from './ImportPreviewTable';
import { MAX_IMPORT_ITEMS, groupPreviewRows, type ImportWarning, type PreviewRow } from './importLogic';
import { createImportPreviewController } from './importPreviewController';

const noRequest = vi.hoisted(() => vi.fn(() => { throw new Error('This preview must use only synthetic inputs'); }));
// Resolve the app's aliases to their real implementations in the Node test runner.
vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/lib/utils', () => vi.importActual('../../lib/utils'));
vi.mock('@/app/shellContext', () => ({ useShellContext: () => ({ registerPaletteCommand: vi.fn() }) }));
vi.mock('@/features/auth/useSession', () => ({ useSession: () => ({ me: null }) }));
vi.mock('./api', () => ({
  previewImport: noRequest, commitImport: noRequest, listIngressGroups: noRequest, localizedImportError: noRequest,
}));

const copy = { en, zh };
const resources = { en: { common: enCommon, import: en }, zh: { common: zhCommon, import: zh } };
const rows: PreviewRow[] = [
  { index: 0, targets: [], ok: true, warnings: [{ code: 'truncated_field', field: 'remark', message: 'row-note' }] },
  { index: 1, targets: [], ok: false, warnings: [] },
];
beforeEach(() => { noRequest.mockClear(); vi.stubGlobal('fetch', noRequest); });
afterEach(() => { vi.unstubAllGlobals(); expect(noRequest).not.toHaveBeenCalled(); });

async function renderLocalized(language: keyof typeof copy, component: ReactElement) {
  const i18n = createInstance();
  await i18n.init({ lng: language, resources });
  return renderToStaticMarkup(<I18nextProvider i18n={i18n}>{component}</I18nextProvider>);
}

function renderPreview(language: keyof typeof copy, props: Partial<ImportPreviewTableProps> = {}) {
  return renderLocalized(language,
    <ImportPreviewTable rows={rows} total={2} accepted={1} rejected={1} {...props} />,
  );
}

const fileNote = (code: string): ImportWarning => ({
  code, field: 'fixture-private-field', message: 'fixture-private-message <a href="https://fixture.invalid/">raw</a>',
});
const fileSection = (html: string) => html.match(/<section aria-labelledby=[^>]*>[\s\S]*?<\/section>/)?.[0] ?? '';

describe('file-level dry-run warnings', () => {
  it.each(['en', 'zh'] as const)('explains which modes exceed the batch limit in %s', async language => {
    for (const code of ['batch_too_large', 'best_effort_batch_too_large'] as const) {
      const notes = fileSection(await renderPreview(language, { fileWarnings: [fileNote(code)] }));
      expect(notes).toContain(copy[language].warnings[code]);
      expect(notes).not.toContain('fixture-private-message');
    }
  });

  it.each(['en', 'zh'] as const)('shows safe, localized file notes separately from row warnings and counts (%s)', async (language) => {
    const { previewTable, warnings } = copy[language];
    const baseline = await renderPreview(language);
    const html = await renderPreview(language, { fileWarnings: [
      fileNote('unsupported_field'), fileNote('unsupported_field'),
      fileNote('truncated_field'), fileNote('fixture-private-code'),
    ] });
    const notes = fileSection(html);
    const body = html.match(/<tbody>[\s\S]*?<\/tbody>/)?.[0] ?? '';
    const rowNote = warnings.truncated_field.replace('{{field}}', 'remark');
    expect(notes).toContain(previewTable.fileWarnings);
    expect(notes).toContain(warnings.unsupported_field_file.replace('{{count}}', '2'));
    expect(notes).toContain(warnings.truncated_field_file.replace('{{count}}', '1'));
    expect(notes).toContain(warnings.fallback_file.replace('{{count}}', '1'));
    expect(notes.match(/<li>/g)).toHaveLength(3);
    expect(notes).not.toContain(rowNote);
    expect(body).toContain(rowNote);
    expect(body).not.toContain(warnings.fallback_file.replace('{{count}}', '1'));
    for (const raw of ['fixture-private-field', 'fixture-private-message', 'fixture-private-code', 'fixture.invalid', '<a ']) {
      expect(notes).not.toContain(raw);
    }
    expect(html).toContain(previewTable.summary.total.replace('{{count}}', '2'));
    expect(html).toContain(previewTable.summary.accepted.replace('{{count}}', '1'));
    expect(html).toContain(previewTable.summary.rejected.replace('{{count}}', '1'));
    expect(html.replace(notes, '')).toBe(baseline);
  });

  it('omits the whole notice for a missing or empty file warning array, even when a row has a warning', async () => {
    const absent = await renderPreview('en');
    expect(absent).toContain(en.warnings.truncated_field.replace('{{field}}', 'remark'));
    expect(absent).not.toContain(en.previewTable.fileWarnings);
    expect(fileSection(absent)).toBe('');
    expect(await renderPreview('en', { fileWarnings: [] })).toBe(absent);
  });

  it('does not require any preview rows to display a file-level warning', async () => {
    const html = await renderPreview('zh', { fileWarnings: [fileNote('unknown')], rows: [], total: 0, accepted: 0, rejected: 0 });
    expect(fileSection(html)).toContain(zh.warnings.fallback_file.replace('{{count}}', '1'));
    expect(html).toContain(zh.previewTable.summary.total.replace('{{count}}', '0'));
    expect(html).toContain(zh.previewTable.filters.warnings.replace('{{count}}', '0'));
    expect(html).not.toContain('<pre');
  });
});

describe('import checks', () => {
  it.each(['en', 'zh'] as const)('displays limits and actionable conflict messages in %s', async language => {
    const labels = copy[language];
    const html = await renderPreview(language, { rows: [
      { ...rows[0], limits: { up: 1000000, down: 0, traffic: 4096, expires: '2035-01-01T01:00:00+01:00' } },
      ...['listen_conflict', 'external_ref_conflict'].map((reason_code, i) => ({
        ...rows[1], index: i + 1, error: { code: 'CONFLICT' as const, message: 'sensitive', request_id: 'r1', details: { reason_code } },
      })),
      ...['outside_port_pool', 'reserved_port'].map((reason_code, i) => ({
        ...rows[1], index: i + 3, error: { code: 'VALIDATION_FAILED' as const, message: 'sensitive', request_id: 'r1', details: { reason_code } },
      })),
    ] });
    expect(html).toContain(labels.templates.listenConflict);
    expect(html).toContain(labels.templates.externalRefConflict);
    expect(html).toContain(labels.templates.outsidePortPool);
    expect(html).toContain(labels.templates.reservedPort);
    expect(html).toContain(labels.previewTable.up.replace('{{value}}', '1000000'));
    expect(html).toContain(labels.previewTable.down.replace('{{value}}', '0'));
    expect(html).toContain(labels.previewTable.traffic.replace('{{value}}', '4096'));
    expect(html).toContain(labels.previewTable.expires.replace('{{value}}', '2035-01-01T00:00:00.000Z'));
    expect(html).not.toContain('sensitive');
  });
});

describe('dry-run row filters', () => {
  const rowNote: ImportWarning = { code: 'fixture-private-row-code', field: 'remark', message: 'fixture-private-row-message' };
  const cappedRows: PreviewRow[] = Array.from({ length: MAX_IMPORT_ITEMS }, (_, index) => ({
    index, targets: [], ok: index % 3 !== 0, warnings: index % 5 === 0 ? [rowNote, rowNote] : [],
  }));

  it('keeps original order and row identity, with overlap and no duplicate per warning', () => {
    const source = Object.freeze([
      { ...rows[0], index: 42 },
      { ...rows[1], index: 6, warnings: [rowNote, rowNote] },
      { ...rows[1], index: 2 },
      { ...rows[0], index: 17, warnings: [] },
    ]);
    const grouped = groupPreviewRows(source);
    expect(grouped.all).toBe(source);
    expect(grouped.rejected.map((row) => row.index)).toEqual([6, 2]);
    expect(grouped.warnings.map((row) => row.index)).toEqual([42, 6]);
    expect(grouped.rejected[0]).toBe(source[1]);
    expect(grouped.warnings[1]).toBe(source[1]);
    expect(groupPreviewRows([])).toEqual({ all: [], rejected: [], conflicts: [], warnings: [] });
  });

  it.each(['en', 'zh'] as const)('renders accessible filters and one aligned first page of a full-size preview (%s)', async (language) => {
    const { filters, summary } = copy[language].previewTable;
    // Deliberately distinct totals to check each count comes from its own scope.
    const html = await renderPreview(language, { rows: cappedRows, total: MAX_IMPORT_ITEMS, accepted: 1400, rejected: 648 });
    const group = html.match(/<fieldset\b[^>]*>[\s\S]*?<\/fieldset>/)?.[0] ?? '';
    expect(group.match(/<legend\b[^>]*>([^<]*)<\/legend>/)?.[1]).toBe(filters.label);
    const radios = [...group.matchAll(/<label\b[^>]*>(<input\b[^>]*>)([^<]*)<\/label>/g)];
    const names = radios.map(([, attrs]) => attrs.match(/\bname="([^"]+)"/)?.[1]);
    expect(names[0]).toBeTruthy();
    expect(new Set(names).size).toBe(1);
    expect(radios.map(([, attrs]) => [attrs.match(/\bvalue="([^"]+)"/)?.[1], attrs.includes(' checked=""')]))
      .toEqual([['all', true], ['rejected', false], ['warnings', false]]);
    expect(radios.every(([, attrs]) => attrs.includes(' type="radio"'))).toBe(true);
    expect(radios.map(([, , label]) => label)).toEqual([
      filters.all.replace('{{count}}', String(MAX_IMPORT_ITEMS)),
      filters.rejected.replace('{{count}}', String(Math.ceil(MAX_IMPORT_ITEMS / 3))),
      filters.warnings.replace('{{count}}', String(Math.ceil(MAX_IMPORT_ITEMS / 5))),
    ]);
    expect(html).toContain(summary.total.replace('{{count}}', String(MAX_IMPORT_ITEMS)));
    expect(html).toContain(summary.accepted.replace('{{count}}', '1400'));
    expect(html).toContain(summary.rejected.replace('{{count}}', '648'));
    expect(html).toContain(resources[language].common.table.pageInfo
      .replace('{{page}}', '1').replace('{{totalPages}}', '103').replace('{{total}}', String(MAX_IMPORT_ITEMS)));

    const body = html.match(/<tbody>[\s\S]*?<\/tbody>/)?.[0] ?? '';
    const highlight = html.match(/<pre\b[^>]*>([\s\S]*?)<\/pre>/)?.[1] ?? '';
    const firstPage = Array.from({ length: 20 }, (_, index) => index + 1);
    expect([...body.matchAll(/<td\b[^>]*>(\d+)<\/td>/g)].map(([, index]) => Number(index))).toEqual(firstPage);
    expect(highlight.split('\n').map((line) => Number(line.split(':')[0]))).toEqual(firstPage);
    expect(body).toContain(copy[language].warnings.fallback.replace('{{field}}', rowNote.field));
    expect(html).not.toContain('fixture-private-row-');
  });
});

// Valid DTO shape, with no real routes, endpoints or credentials.
const acceptedDto: RouteCreateRequest = {
  workspace_id: 'fixture-workspace', ingress_group_id: 'fixture-group', remark: 'fixture DTO', tags: [], sort_order: 0,
  protocol: 'tcp', matcher_type: 'port', matcher_value: '0', direction: 'forward', port_map_mode: 'one_to_one',
  hops: [], targets: [], dns_policy: 'prefer_v4', inbound_proxy_protocol: 'off', outbound_proxy_protocol: 'off',
  trusted_proxies: [], traffic_reset_cycle: 'none', listen_port_start: 0, listen_port_end: 0,
  guard: {
    block_port_25: true, block_ssrf_private: true, src_allow_cidrs: [], src_deny_cidrs: [],
    require_tls: false, block_plain_http: false, peek_timeout_ms: 0, max_concurrent_conns: 0,
    max_concurrent_per_ip: 0, sni_whitelist: [], sni_blacklist: [], block_http_bittorrent: false,
  },
  rate_limit: { default_rate_bps: 0, burst_bytes: 0, max_conns: 0 },
};

it.each([['en', 0], ['en', 2], ['zh', 0], ['zh', 2]] as const)(
  'describes the commit button with the actual DTO count (%s, %i)', async (language, count) => {
    const controller = createImportPreviewController({
      previewImport: async () => ({
        format: 'realm', rows, report: { format: 'realm', total: 2, accepted: 1, rejected: 1, items: rows },
        items: Array.from({ length: count }, () => acceptedDto),
      }),
      commitImport: noRequest,
    });
    controller.updatePlacement({ workspaceId: acceptedDto.workspace_id, ingressGroupId: acceptedDto.ingress_group_id });
    await controller.selectFile(new File([], 'fixture.toml'));
    await controller.runPreview();
    const html = await renderLocalized(language, <ImportPage controller={controller} />);
    const button = html.match(/<button\b[^>]*>[^<]*<\/button>/g)?.find((item) => item.endsWith(`>${copy[language].commit}</button>`)) ?? '';
    const id = button.match(/aria-describedby="([^"]+)"/)?.[1];
    expect(id).toBeTruthy();
    expect(button.includes(' disabled=""')).toBe(count === 0);
    const desc = html.match(/<p\b[^>]*>[^<]*<\/p>/g)?.find((item) => item.includes(` id="${id}"`));
    expect(desc).toContain(copy[language].commitScopeHint.replace('{{count}}', String(count)));
    expect(desc).not.toContain('sr-only');
  },
);

it.each(['en', 'zh'] as const)('explains direct UDP hostname rejections in every format (%s)', async language => {
  for (const fileWarnings of [[], [fileNote('direct_template')]]) {
    const html = await renderPreview(language, { fileWarnings, rows: [{
      index: 0, targets: [], ok: false, warnings: [],
      error: { code: 'VALIDATION_FAILED', message: 'private-error',
        request_id: 'r1', details: { reason_code: 'udp_target_requires_ip', field: 'target' } },
    }] });
    expect(html).toContain(copy[language].templates.udpTarget);
    expect(html).not.toContain('private-error');
  }
});

it.each(['en', 'zh'] as const)('marks conflicts separately and identifies the earlier duplicate row in %s', async language => {
  const conflict: PreviewRow = {
    index: 2, targets: [], ok: false, warnings: [],
    error: { code: 'CONFLICT', message: 'private-error',
      request_id: 'r1', details: { reason_code: 'duplicate_item', conflict_index: '0' } },
  };
  const html = await renderPreview(language, { rows: [...rows, conflict], total: 3, rejected: 2 });
  const labels = copy[language];
  expect(html).toContain(labels.previewTable.duplicateRow.replace('{{number}}', '1'));
  expect(html).toContain(labels.previewTable.filters.conflicts.replace('{{count}}', '1'));
  expect(html).toContain(labels.export.preview);
  expect(html).not.toContain('private-error');
});
