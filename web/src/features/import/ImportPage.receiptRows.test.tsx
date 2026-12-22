import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import enCommon from '../../locales/en/common.json';
import enImport from '../../locales/en/import.json';
import zhCommon from '../../locales/zh/common.json';
import zhImport from '../../locales/zh/import.json';
import type { BatchMode, BatchRoutesResponse, ImportPreviewOutcome, RouteCreateRequest } from './api';
import { ImportPage } from './ImportPage';
import { createImportPreviewController, type ImportPreviewController } from './importPreviewController';

const noTransport = vi.hoisted(() => vi.fn(() => { throw new Error('unexpected real transport'); }));
vi.mock('@/app/shellContext', () => ({ useShellContext: () => ({ registerPaletteCommand: vi.fn() }) }));
vi.mock('@/features/auth/useSession', () => ({ useSession: () => ({ me: null }) }));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/lib/utils', () => vi.importActual('../../lib/utils'));
vi.mock('./api', () => ({
  previewImport: noTransport, commitImport: noTransport, listIngressGroups: noTransport,
  localizedImportError: noTransport,
}));
beforeEach(() => { noTransport.mockClear(); vi.stubGlobal('fetch', noTransport); });
afterEach(() => { vi.unstubAllGlobals(); expect(noTransport).not.toHaveBeenCalled(); });

const refFor = (index: number) => 'realm:synthetic-private-ref-' + index;

function route(sourceIndex: number): RouteCreateRequest {
  // Opaque in-memory test DTO: no hosts, credentials or usable listen ports.
  return {
    workspace_id: 'synthetic-workspace', ingress_group_id: 'synthetic-group',
    external_ref: refFor(sourceIndex),
    metadata: { source_format: 'realm', source_index: sourceIndex, opaque: 'synthetic-private-metadata' },
    remark: 'synthetic-private-remark', tags: [], sort_order: 0,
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
}

function previewAt(accepted = [1, 3]): ImportPreviewOutcome {
  const rows = Array.from({ length: Math.max(...accepted) + 1 }, (_, index) => {
    const ok = accepted.includes(index);
    // One rejected row has no ref; another can share a ref with an accepted row.
    const external_ref = ok ? refFor(index) : index === accepted[0] + 1 ? refFor(accepted[0]) : undefined;
    return { index, external_ref, ok, targets: [], warnings: [] };
  });
  return {
    format: 'realm', rows, items: accepted.map(route),
    report: {
      format: 'realm', total: rows.length, accepted: accepted.length, rejected: rows.length - accepted.length,
      items: rows.map(({ index, external_ref, ok }) => ({ index, external_ref, ok, warnings: [] })),
    },
  };
}

function wireReply(mode: BatchMode, indices: readonly number[] = [1, 0]): BatchRoutesResponse {
  return {
    mode,
    results: indices.map((index): BatchRoutesResponse['results'][number] => mode === 'atomic' || index === 0
      ? { index, ok: true, route_id: 'synthetic-private-route' }
      : {
        index, ok: false, error: {
          code: 'VALIDATION_FAILED', message: 'synthetic-private-error',
          details: { field: 'synthetic-private-field' }, request_id: 'synthetic-private-request',
        },
      }),
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((accept) => { resolve = accept; });
  return { promise, resolve };
}

async function setup(outcome: ImportPreviewOutcome) {
  const preview = vi.fn<Parameters<typeof createImportPreviewController>[0]['previewImport']>()
    .mockResolvedValue(outcome);
  const commit = vi.fn<(items: RouteCreateRequest[], mode: BatchMode) => Promise<BatchRoutesResponse>>();
  const controller = createImportPreviewController({ previewImport: preview, commitImport: commit });
  controller.updatePlacement({ workspaceId: 'synthetic-workspace', ingressGroupId: 'synthetic-group' });
  await controller.selectFile(new File([], 'synthetic.toml'));
  return { controller, preview, commit };
}

const resources = { en: { common: enCommon, import: enImport }, zh: { common: zhCommon, import: zhImport } };
type Language = keyof typeof resources;

async function renderPage(controller: ImportPreviewController, language: Language = 'en') {
  const i18n = createInstance();
  await i18n.init({ lng: language, resources });
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><ImportPage controller={controller} /></I18nextProvider>,
  );
}

const numberLabel = (copy: string, number: number) => copy.replace('{{number}}', String(number));

function receipt(html: string, number: number, language: Language = 'en'): string {
  const label = numberLabel(resources[language].import.results.batch, number);
  return html.match(/<article\b[^>]*>[\s\S]*?<\/article>/g)
    ?.find((card) => card.includes('aria-label="' + label + '"')) ?? '';
}

const receiptRows = (card: string) => card.match(/<li\b[^>]*>[\s\S]*?<\/li>/g) ?? [];

function expectNumbering(card: string, pairs: readonly (readonly [number, number])[], language: Language = 'en') {
  const { batchItem, previewRow } = resources[language].import.results;
  const lines = receiptRows(card);
  expect(lines).toHaveLength(pairs.length);
  pairs.forEach(([item, row], pos) => {
    expect(lines[pos]).toContain(numberLabel(batchItem, item));
    expect(lines[pos]).toContain(numberLabel(previewRow, row));
  });
}

describe('original preview row labels in import receipts', () => {
  it.each([
    ['en', 'atomic'], ['en', 'best_effort'], ['zh', 'atomic'], ['zh', 'best_effort'],
  ] as const)('preserves original and batch numbers for %s %s receipts with reversed response order', async (language, mode) => {
    const data = previewAt();
    const { controller, commit } = await setup(data);
    await controller.runPreview();
    controller.setMode(mode);
    commit.mockResolvedValueOnce(wireReply(mode));
    await controller.runCommit();

    const { results } = resources[language].import;
    const card = receipt(await renderPage(controller, language), 1, language);
    expectNumbering(card, [[2, 4], [1, 2]], language);
    expect(card).toContain(results.returned);
    expect(receiptRows(card)[0]).toContain(mode === 'atomic' ? results.itemOk : results.itemValidation);
    expect(receiptRows(card)[1]).toContain(results.itemOk);
    expect(card).not.toContain('synthetic-private');
    expect(JSON.stringify(controller.getSnapshot().latestReceipt)).not.toContain('synthetic-private');
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit.mock.lastCall?.[0]).toBe(data.items);
    expect(commit.mock.lastCall?.[1]).toBe(mode);
  });

  it('uses original rows beyond the visible preview page', async () => {
    const data = previewAt([21, 24]);
    const { controller, commit } = await setup(data);
    await controller.runPreview();
    commit.mockResolvedValueOnce(wireReply('best_effort'));
    await controller.runCommit();

    expectNumbering(receipt(await renderPage(controller), 1), [[2, 25], [1, 22]]);
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit.mock.lastCall?.[0]).toBe(data.items);
  });

  it('keeps dispatch-time numbers through a late receipt, mode changes, and the next submission', async () => {
    const earlier = previewAt();
    const later = previewAt([0, 2]);
    const { controller, preview, commit } = await setup(earlier);
    await controller.runPreview();
    const first = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(first.promise);
    const firstCommit = controller.runCommit();
    controller.clearFile();
    controller.setMode('atomic');
    // Even mutation of the old fixture cannot change indices already captured at dispatch.
    earlier.rows[1].index = 0;
    earlier.report.items[1].index = 0;
    first.resolve(wireReply('best_effort'));
    await firstCommit;

    await controller.selectFile(new File([], 'synthetic-next.toml'));
    preview.mockResolvedValueOnce(later);
    await controller.runPreview();
    const second = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(second.promise);
    const secondCommit = controller.runCommit();
    controller.setMode('best_effort');
    let html = await renderPage(controller);
    const oldCard = receipt(html, 1);
    expectNumbering(oldCard, [[2, 4], [1, 2]]);
    expect(oldCard).toContain(enImport.results.earlierPreview);
    expect(oldCard).toContain(enImport.results.modeBestEffort);
    expect(receipt(html, 2)).toContain(enImport.results.waiting);
    expect(receiptRows(receipt(html, 2))).toHaveLength(0);

    second.resolve(wireReply('atomic'));
    await secondCommit;
    html = await renderPage(controller);
    expect(receipt(html, 1)).toBe('');
    expectNumbering(receipt(html, 2), [[2, 3], [1, 1]]);
    expect(receipt(html, 2)).toContain(enImport.results.modeAtomic);
    expect(commit).toHaveBeenCalledTimes(2);
    expect(commit.mock.calls[0][0]).toBe(earlier.items);
    expect(commit.mock.calls[1][0]).toBe(later.items);
    expect(commit.mock.calls.map(([, mode]) => mode)).toEqual(['best_effort', 'atomic']);
  });

  it('does not map a new submission to the older preview that resolves out of order', async () => {
    const later = previewAt([0, 2]);
    const { controller, preview, commit } = await setup(later);
    const stale = deferred<ImportPreviewOutcome>();
    preview.mockReturnValueOnce(stale.promise);
    const firstPreview = controller.runPreview();
    controller.updatePlacement({ pinnedNodeId: 'synthetic-next-node' });
    await controller.runPreview();
    stale.resolve(previewAt());
    await firstPreview;
    commit.mockResolvedValueOnce(wireReply('best_effort'));
    await controller.runCommit();
    expectNumbering(receipt(await renderPage(controller), 1), [[2, 3], [1, 1]]);
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit.mock.lastCall?.[0]).toBe(later.items);
  });

  it.each([
    { name: 'reordered rows', change: (d) => { d.rows.reverse(); } },
    { name: 'reordered report rows', change: (d) => { d.report.items.reverse(); } },
    { name: 'reordered submitted items', change: (d) => { d.items.reverse(); } },
    { name: 'report row missing', change: (d) => { d.report.items.pop(); } },
    { name: 'incorrect total', change: (d) => { d.report.total++; } },
    { name: 'incorrect accepted count', change: (d) => { d.report.accepted--; } },
    { name: 'incorrect rejected count', change: (d) => { d.report.rejected++; } },
    { name: 'incorrect outcome format', change: (d) => { d.format = 'generic_csv'; } },
    { name: 'incorrect report format', change: (d) => { d.report.format = 'generic_csv'; } },
    { name: 'duplicate matching indices', change: (d) => { d.rows[3].index = d.report.items[3].index = 1; } },
    { name: 'non-integer matching indices', change: (d) => { d.rows[3].index = d.report.items[3].index = 3.5; } },
    { name: 'disagreeing status', change: (d) => { d.report.items[0].ok = true; } },
    { name: 'non-boolean matching status', change: (d) => {
      Object.assign(d.rows[1], { ok: 'true' });
      Object.assign(d.report.items[1], { ok: 'true' });
    } },
    { name: 'accepted report with a contradictory error', change: (d) => {
      d.report.items[1].error = { code: 'VALIDATION_FAILED', message: 'synthetic-private-error', request_id: 'r2', details: {} };
    } },
    { name: 'missing accepted ref', change: (d) => { delete d.report.items[1].external_ref; } },
    { name: 'mismatched accepted ref', change: (d) => { d.items[0].external_ref = refFor(0); } },
    { name: 'blank matching ref', change: (d) => {
      d.rows[1].external_ref = d.report.items[1].external_ref = d.items[0].external_ref = ' ';
    } },
    { name: 'duplicate matching accepted refs', change: (d) => {
      d.rows[3].external_ref = d.report.items[3].external_ref = d.items[1].external_ref = refFor(1);
    } },
    { name: 'missing metadata', change: (d) => { delete d.items[0].metadata; } },
    { name: 'missing metadata index', change: (d) => { d.items[0].metadata = { source_format: 'realm' }; } },
    { name: 'incorrect metadata format', change: (d) => {
      d.items[0].metadata = { source_format: 'generic_csv', source_index: 1 };
    } },
    { name: 'incorrect metadata index', change: (d) => {
      d.items[0].metadata = { source_format: 'realm', source_index: 0 };
    } },
    { name: 'non-number metadata index', change: (d) => {
      d.items[0].metadata = { source_format: 'realm', source_index: '1' };
    } },
    { name: 'unreadable display detail', change: (d) => {
      Object.defineProperty(d.report.items[1], 'external_ref', {
        get() { throw new Error('synthetic-private-preview'); },
      });
    } },
  ] satisfies { name: string; change: (data: ImportPreviewOutcome) => void }[])(
    'keeps the submitted items and receipt confirmation unchanged when proof fails ($name)',
    async ({ change }) => {
      const data = previewAt();
      change(data);
      const { controller, commit } = await setup(data);
      await controller.runPreview();
      commit.mockResolvedValueOnce(wireReply('best_effort'));
      await controller.runCommit();
      controller.clearFile();

      const card = receipt(await renderPage(controller), 1);
      expect(card).toContain(enImport.results.returned);
      const lines = receiptRows(card);
      expect(lines).toHaveLength(2);
      expect(lines[0]).toContain(numberLabel(enImport.results.batchItem, 2));
      expect(lines[1]).toContain(numberLabel(enImport.results.batchItem, 1));
      expect(card).not.toContain(enImport.results.previewRow.split('{{number}}')[0]);
      expect(card).not.toContain('synthetic-private');
      expect(commit).toHaveBeenCalledTimes(1);
      expect(commit.mock.lastCall?.[0]).toBe(data.items);
      expect(commit.mock.lastCall?.[1]).toBe('best_effort');
    },
  );

  it.each([
    { name: 'duplicate', indices: [0, 0] },
    { name: 'out of range', indices: [0, 2] },
    { name: 'fractional', indices: [0, 0.5] },
  ])('keeps a response with a $name result index unconfirmed despite a valid mapping', async ({ indices }) => {
    const { controller, commit } = await setup(previewAt());
    await controller.runPreview();
    commit.mockResolvedValueOnce(wireReply('best_effort', indices));
    await controller.runCommit();

    const card = receipt(await renderPage(controller), 1);
    expect(card).toContain(enImport.results.responseUnconfirmed);
    expect(card).not.toContain(enImport.results.returned);
    expect(receiptRows(card)).toHaveLength(0);
    expect(commit).toHaveBeenCalledTimes(1);
  });
});
