import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { unwrapApiData } from '../../api/client';
import common from '../../locales/en/common.json';
import copy from '../../locales/en/import.json';
import zhCommon from '../../locales/zh/common.json';
import zhCopy from '../../locales/zh/import.json';
import type { BatchMode, BatchRoutesResponse, ImportPreviewOutcome, RouteCreateRequest } from './api';
import { ImportPage } from './ImportPage';
import { createImportPreviewController, type ImportPreviewController } from './importPreviewController';

const noTransport = vi.hoisted(() => vi.fn(() => { throw new Error('unexpected real transport'); }));
vi.mock('@/app/shellContext', () => ({ useShellContext: () => ({ registerPaletteCommand: vi.fn() }) }));
vi.mock('@/features/auth/useSession', () => ({ useSession: () => ({ me: null }) }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '/synthetic-panel' }) }));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/lib/utils', () => vi.importActual('../../lib/utils'));
vi.mock('./api', async (load) => ({
  ...await load<typeof import('./api')>(),
  previewImport: noTransport,
  commitImport: noTransport,
  listIngressGroups: noTransport,
}));

beforeEach(() => { noTransport.mockClear(); vi.stubGlobal('fetch', noTransport); });
afterEach(() => { vi.unstubAllGlobals(); expect(noTransport).not.toHaveBeenCalled(); });

const placement = {
  workspaceId: 'synthetic-workspace',
  ingressGroupId: 'synthetic-group',
  pinnedNodeId: 'synthetic-node',
  defaultProtocol: 'tcp',
  allowPrivateLan: false,
};
const wireContext = {
  workspace_id: placement.workspaceId,
  ingress_group_id: placement.ingressGroupId,
  pinned_ingress_node_id: placement.pinnedNodeId,
  default_protocol: placement.defaultProtocol,
  allow_private_lan: placement.allowPrivateLan,
};

// An opaque DTO for the in-memory adapter assertion only, with no endpoints or credentials.
const acceptedItem: RouteCreateRequest = {
  workspace_id: placement.workspaceId, pinned_ingress_node_id: placement.pinnedNodeId, remark: 'synthetic item', tags: [], sort_order: 0,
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

function outcome(remark: string, format: ImportPreviewOutcome['format'] = 'realm'): ImportPreviewOutcome {
  return {
    format, rows: [{ index: 0, remark, targets: [], ok: true, warnings: [] }],
    report: { format, total: 1, accepted: 1, rejected: 0, items: [{ index: 0, ok: true, warnings: [] }] },
    items: [acceptedItem],
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((accept, fail) => { resolve = accept; reject = fail; });
  return { promise, resolve, reject };
}

const fixtureFile = (name = 'synthetic.toml') => new File([], name, { lastModified: 1 });

function setup() {
  const preview = vi.fn<Parameters<typeof createImportPreviewController>[0]['previewImport']>()
    .mockResolvedValue(outcome('synthetic preview'));
  const commit = vi.fn<(items: RouteCreateRequest[], mode: BatchMode) => Promise<BatchRoutesResponse>>();
  const controller = createImportPreviewController({ previewImport: preview, commitImport: commit });
  return { controller, preview, commit };
}

async function loadFile(controller: ImportPreviewController) {
  controller.updatePlacement(placement);
  const file = fixtureFile();
  await controller.selectFile(file);
  return file;
}

// SSR observes successive snapshots of the same controller the real page wires to
// its handlers. These are ordinary synthetic interactions, not browser/DOM clicks.
const resources = { en: { common, import: copy }, zh: { common: zhCommon, import: zhCopy } };

async function renderPage(controller: ImportPreviewController, language: keyof typeof resources = 'en') {
  const i18n = createInstance();
  await i18n.init({ lng: language, resources });
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><ImportPage controller={controller} /></I18nextProvider>,
  );
}

function button(html: string, label: string): string {
  const markup = html.match(/<button\b[^>]*>[^<]*<\/button>/g)?.find((item) => item.endsWith(`>${label}</button>`));
  if (!markup) throw new Error(`Missing button: ${label}`);
  return markup;
}

function expectCommit(html: string, enabled: boolean) {
  expect(button(html, copy.commit).includes(' disabled=""')).toBe(!enabled);
}

function receipt(html: string, number: number, language: keyof typeof resources = 'en') {
  const label = resources[language].import.results.batch.replace('{{number}}', String(number));
  return html.match(/<article\b[^>]*>[\s\S]*?<\/article>/g)?.find((item) => item.includes(`aria-label="${label}"`)) ?? '';
}

describe('import preview freshness in the real page', () => {
  it('never resubmits a non-direct route returned by an importer', async () => {
    const { controller, preview, commit } = setup();
    const projected = outcome('unsupported path');
    projected.items = [{ ...acceptedItem, hops: [{ hop_index: 0, node_id: placement.pinnedNodeId, origin: 'local',
      endpoint: 'example.org:443', scheme: 'tls', via_endpoint: '', server_name: '', pinned_spki_sha256: '' }] }];
    preview.mockResolvedValue(projected);
    await loadFile(controller);
    await controller.runPreview();
    expect(await renderPage(controller)).toContain(copy.validation.templateMismatch);
    await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();
  });

  it.each([
    ['realm', 'a.toml'], ['gost_v3', 'a.yaml'], ['generic_csv', 'a.csv'], ['generic_json', 'a.json'],
  ] as const)('keeps %s previews readable, but requires an ingress on every submitted rule', async (format, file) => {
    const { controller, preview, commit } = setup();
    const missing = outcome('missing ingress', format);
    missing.items = [{ ...acceptedItem, pinned_ingress_node_id: undefined }];
    preview.mockResolvedValue(missing);
    controller.selectFormat(format);
    controller.updatePlacement({ workspaceId: placement.workspaceId });
    await controller.selectFile(fixtureFile(file));
    await controller.runPreview();
    const html = await renderPage(controller);
    expect(html).toContain('missing ingress');
    expect(html).toContain(copy.templates.ingressRequired);
    expectCommit(html, false);
    await controller.runCommit();
    controller.updatePlacement({ pinnedNodeId: placement.pinnedNodeId });
    await controller.runPreview();
    await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();
    preview.mockResolvedValue(outcome('placed', format));
    await controller.runPreview();
    expectCommit(await renderPage(controller), true);
    await controller.runCommit();
    expect(commit).toHaveBeenCalledOnce();
  });

  it.each([2_097_152, 2_097_153])('checks the UTF-8 CSV batch at %i atomic bytes on every mode change', async bytes => {
    const { controller, preview, commit } = setup();
    const data = outcome('expanded', 'generic_csv');
    data.items = Array.from({ length: 2048 }, () => ({ ...acceptedItem, remark: '规则"\\' }));
    const gap = bytes - Buffer.byteLength(JSON.stringify({ mode: 'atomic', items: data.items }));
    data.items.forEach((row, i) => { row.remark += 'a'.repeat(Math.floor(gap / 2048) + Number(i < gap % 2048)); });
    preview.mockResolvedValue(data);
    controller.selectFormat('generic_csv');
    controller.updatePlacement(placement);
    await controller.selectFile(fixtureFile('rules.csv'));
    await controller.runPreview();
    expect(await renderPage(controller)).toContain(copy.templates.batchTooLarge);
    await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();
    controller.setMode('atomic');
    expectCommit(await renderPage(controller), bytes === 2_097_152);
    await controller.runCommit();
    expect(commit).toHaveBeenCalledTimes(bytes === 2_097_152 ? 1 : 0);
    controller.setMode('best_effort');
    expectCommit(await renderPage(controller), false);
  });

  it('enables a normal preview, preserves wire-equivalent edits and lets mode change independently', async () => {
    const { controller, preview } = setup();
    expectCommit(await renderPage(controller), false);
    await controller.selectFile(fixtureFile());
    controller.updatePlacement({
      ...placement, workspaceId: ` ${placement.workspaceId} `, pinnedNodeId: `  ${placement.pinnedNodeId}  `,
    });
    const file = controller.getSnapshot().inputs.file;
    await controller.runPreview();
    expect(preview).toHaveBeenCalledTimes(1);
    expect(preview).toHaveBeenCalledWith('realm', file, wireContext);
    const generation = controller.getSnapshot().generation;
    let html = await renderPage(controller);
    expect(html).toContain('synthetic preview');
    expectCommit(html, true);
    controller.updatePlacement({ workspaceId: placement.workspaceId, pinnedNodeId: placement.pinnedNodeId });
    controller.setMode('atomic');
    html = await renderPage(controller);
    expect(html).toContain(copy.mode.hintAtomic);
    expectCommit(html, true);
    expect(controller.getSnapshot().generation).toBe(generation);
  });

  it.each([
    ['workspace', { workspaceId: 'synthetic-other-workspace' }],
    ['ingress group', { ingressGroupId: '' }],
    ['pinned node', { pinnedNodeId: ' ' }],
    ['default protocol', { defaultProtocol: 'udp' }],
    ['LAN choice', { allowPrivateLan: true }],
  ] as const)('requires a fresh preview after a real %s change even if reverted', async (_name, change) => {
    const { controller, preview } = setup();
    await loadFile(controller);
    await controller.runPreview();
    expectCommit(await renderPage(controller), true);
    controller.updatePlacement(change);
    let html = await renderPage(controller);
    expect(html).not.toContain('synthetic preview');
    expectCommit(html, false);
    controller.updatePlacement(placement);
    expectCommit(await renderPage(controller), false);
    preview.mockResolvedValueOnce(outcome('fresh synthetic preview'));
    await controller.runPreview();
    html = await renderPage(controller);
    expect(html).toContain('fresh synthetic preview');
    expectCommit(html, true);
  });

  it('requires a fresh preview after file reselection, format selection or clearing', async () => {
    const { controller, preview } = setup();
    const original = await loadFile(controller);
    await controller.runPreview();
    expectCommit(await renderPage(controller), true);

    const replacement = fixtureFile();
    expect(replacement).not.toBe(original);
    expect([replacement.name, replacement.size, replacement.lastModified]).toEqual([original.name, original.size, original.lastModified]);
    await controller.selectFile(replacement);
    expectCommit(await renderPage(controller), false);
    await controller.runPreview();
    expect(preview.mock.lastCall?.[1]).toBe(replacement);
    expectCommit(await renderPage(controller), true);

    await controller.selectFile(replacement);
    expectCommit(await renderPage(controller), false);
    controller.selectFormat('gost_v3');
    expect(controller.getSnapshot().inputs.file).toBeNull();
    expectCommit(await renderPage(controller), false);
    const yaml = fixtureFile('synthetic.yaml');
    await controller.selectFile(yaml);
    preview.mockResolvedValueOnce(outcome('synthetic YAML preview', 'gost_v3'));
    await controller.runPreview();
    expect(preview).toHaveBeenLastCalledWith('gost_v3', yaml, wireContext);
    expectCommit(await renderPage(controller), true);
    controller.clearFile();
    expectCommit(await renderPage(controller), false);
  });

  it('uses late workspace prefill only when empty and invalidates a cleared workspace', async () => {
    const { controller, preview } = setup();
    const arrival = deferred<string>();
    const prefill = arrival.promise.then(controller.prefillWorkspace);
    const file = fixtureFile();
    await controller.selectFile(file);
    await controller.runPreview();
    expect(await renderPage(controller)).toContain(copy.validation.workspaceRequired);
    expect(preview).not.toHaveBeenCalled();

    arrival.resolve(placement.workspaceId);
    await prefill;
    await controller.runPreview();
    expect(preview).toHaveBeenCalledWith('realm', file, {
      workspace_id: placement.workspaceId, ingress_group_id: undefined, pinned_ingress_node_id: undefined,
      default_protocol: 'tcp', allow_private_lan: false,
    });
    expectCommit(await renderPage(controller), false);
    expect(await renderPage(controller)).toContain(copy.templates.ingressRequired);
    controller.updatePlacement({ pinnedNodeId: ' ' });
    expectCommit(await renderPage(controller), false);
    controller.updatePlacement({ pinnedNodeId: placement.pinnedNodeId });
    await controller.runPreview();
    expectCommit(await renderPage(controller), true);
    controller.updatePlacement({ workspaceId: '' });
    expectCommit(await renderPage(controller), false);

    const laterArrival = deferred<string>();
    const laterPrefill = laterArrival.promise.then(controller.prefillWorkspace);
    controller.updatePlacement({ workspaceId: placement.workspaceId });
    laterArrival.resolve('ignored-prefill');
    await laterPrefill;
    expect(controller.getSnapshot().inputs.workspaceId).toBe(placement.workspaceId);
    expectCommit(await renderPage(controller), false);
  });

  it.each([
    ['success', 'pending'],
    ['error', 'pending'],
    ['success', 'ready'],
    ['error', 'ready'],
  ] as const)('ignores older %s while the newer request is %s', async (older, newer) => {
    const { controller, preview } = setup();
    await loadFile(controller);
    const first = deferred<ImportPreviewOutcome>();
    const second = deferred<ImportPreviewOutcome>();
    preview.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    const runFirst = controller.runPreview();
    controller.updatePlacement({ pinnedNodeId: 'other-synthetic-node' });
    const runSecond = controller.runPreview();
    controller.updatePlacement({ pinnedNodeId: '  other-synthetic-node  ' });
    expect(preview).toHaveBeenCalledTimes(2);
    expect(button(await renderPage(controller), copy.actions.previewing)).toContain(' disabled=""');

    const completeSecond = () => second.resolve(outcome('new synthetic result'));
    if (newer === 'ready') {
      completeSecond();
      await runSecond;
    }
    if (older === 'success') first.resolve(outcome('obsolete synthetic result'));
    else first.reject(new Error('obsolete synthetic failure'));
    await runFirst;

    let html = await renderPage(controller);
    expect(html).not.toContain('obsolete synthetic result');
    expect(html).not.toContain(copy.errors.UNKNOWN_ERROR);
    if (newer === 'pending') {
      expectCommit(html, false);
      expect(button(html, copy.actions.previewing)).toContain(' disabled=""');
      completeSecond();
      await runSecond;
      html = await renderPage(controller);
    }
    expect(html).toContain('new synthetic result');
    expectCommit(html, true);
  });

  it('does not restore a pending preview after editing and reverting the current input', async () => {
    const { controller, preview } = setup();
    await loadFile(controller);
    const previous = deferred<ImportPreviewOutcome>();
    preview.mockReturnValueOnce(previous.promise);
    const pending = controller.runPreview();
    controller.updatePlacement({ defaultProtocol: 'udp' });
    controller.updatePlacement({ defaultProtocol: placement.defaultProtocol });
    previous.resolve(outcome('obsolete after reverting'));
    await pending;
    const html = await renderPage(controller);
    expect(html).not.toContain('obsolete after reverting');
    expectCommit(html, false);
    expect(button(html, copy.preview)).not.toContain(' disabled=""');
  });

  it('shows a current preview error, then permits a successful retry', async () => {
    const { controller, preview } = setup();
    await loadFile(controller);
    preview.mockRejectedValueOnce(new Error('current synthetic failure'));
    await controller.runPreview();
    let html = await renderPage(controller);
    expect(html).toContain(copy.errors.UNKNOWN_ERROR);
    expect(button(html, copy.preview)).not.toContain(' disabled=""');
    expectCommit(html, false);
    await controller.runPreview();
    html = await renderPage(controller);
    expect(html).not.toContain(copy.errors.UNKNOWN_ERROR);
    expectCommit(html, true);
  });

  it('checks freshness again at dispatch and sends only the ready result and current mode to the in-memory port', async () => {
    const { controller, preview, commit } = setup();
    await loadFile(controller);
    await controller.runPreview();
    expectCommit(await renderPage(controller), true);
    controller.updatePlacement({ ingressGroupId: '' });
    await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();

    const fresh = outcome('ready synthetic result');
    preview.mockResolvedValueOnce(fresh);
    await controller.runPreview();
    controller.setMode('atomic');
    const result = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(result.promise);
    const first = controller.runCommit();
    await controller.runCommit();
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit.mock.lastCall?.[0]).toBe(fresh.items);
    expect(commit.mock.lastCall?.[1]).toBe('atomic');
    expect(button(await renderPage(controller), copy.actions.committing)).toContain(' disabled=""');
    result.resolve({ mode: 'atomic', results: [{ index: 0, ok: true }] });
    await first;
    expect(await renderPage(controller)).toContain(copy.results.title);
  });

  it('does not enable commit for a current preview with zero accepted items', async () => {
    const { controller, preview, commit } = setup();
    await loadFile(controller);
    preview.mockResolvedValueOnce({
      format: 'realm', rows: [], items: [], report: { format: 'realm', total: 0, accepted: 0, rejected: 0, items: [] },
    });
    await controller.runPreview();
    expectCommit(await renderPage(controller), false);
    await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();
  });
});

describe('submission receipts in the real import page', () => {
  const confirmed: BatchRoutesResponse = { mode: 'best_effort', results: [{ index: 0, ok: true }] };

  it.each(['en', 'zh'] as const)('labels an in-memory submission and its mixed receipt without rebinding on edits (%s)', async (language) => {
    const { controller, preview, commit } = setup();
    const { results, title } = resources[language].import;
    const data = { ...outcome('synthetic preview'), items: [acceptedItem, acceptedItem] };
    preview.mockResolvedValueOnce(data);
    await loadFile(controller);
    await controller.runPreview();
    expect(await renderPage(controller, language)).not.toContain(results.title);
    expect(await renderPage(controller, language)).toContain(title);

    const reply = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(reply.promise);
    const dispatched = controller.runCommit();
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit.mock.lastCall?.[0]).toBe(data.items);
    const original = controller.getSnapshot().pendingSubmission;
    let card = receipt(await renderPage(controller, language), 1, language);
    expect(card).toContain(results.waiting);
    expect(card).toContain(results.currentPreview);
    expect(card).toContain(results.modeBestEffort);

    controller.updatePlacement({ workspaceId: 'other-synthetic-workspace' });
    controller.updatePlacement({ workspaceId: placement.workspaceId });
    controller.setMode('atomic');
    card = receipt(await renderPage(controller, language), 1, language);
    expect(card).toContain(results.earlierPreview);
    expect(card).toContain(results.waiting);
    expect(card).toContain(results.modeBestEffort);
    expect(card).not.toContain(results.modeAtomic);
    expect(controller.getSnapshot().pendingSubmission).toBe(original);

    reply.resolve({ mode: 'best_effort', results: [
      { index: 1, ok: false, error: {
        code: 'VALIDATION_FAILED', message: 'fixture-private-server-message',
        details: { field: 'fixture-private-field', target: 'fixture-private-target' }, request_id: 'fixture-private-request',
      } },
      { index: 0, ok: true, route_id: 'fixture-private-route' },
    ] });
    await dispatched;
    card = receipt(await renderPage(controller, language), 1, language);
    expect(card).toContain(results.earlierPreview);
    expect(card).toContain(results.latest);
    expect(card).toContain(results.returned);
    expect(card).toContain(results.succeeded.replace('{{count}}', '1'));
    expect(card).toContain(results.failed.replace('{{count}}', '1'));
    expect(card).toContain(results.itemValidation);
    expect(card).toContain(results.itemOk);
    expect(card).toContain('#2</span>');
    expect(card).toContain('#1</span>');
    expect(card.indexOf('#2</span>')).toBeLessThan(card.indexOf('#1</span>'));
    expect(card).not.toContain('fixture-private-');
    expect(card).not.toContain(results.waiting);
    expect(commit).toHaveBeenCalledTimes(1);
  });

  it('keeps the most recent response through reset and a new preview, replacing it only when the next submission ends', async () => {
    const { controller, commit } = setup();
    const file = await loadFile(controller);
    await controller.runPreview();
    commit.mockResolvedValueOnce(confirmed);
    await controller.runCommit();
    expect(receipt(await renderPage(controller), 1)).toContain(copy.results.currentPreview);

    controller.clearFile();
    expect(receipt(await renderPage(controller), 1)).toContain(copy.results.earlierPreview);
    await controller.selectFile(file);
    await controller.runPreview();
    let html = await renderPage(controller);
    expect(receipt(html, 1)).toContain(copy.results.earlierPreview);
    expectCommit(html, true);
    expect(commit).toHaveBeenCalledTimes(1);

    const reply = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(reply.promise);
    const second = controller.runCommit();
    html = await renderPage(controller);
    expect(receipt(html, 1)).toContain(copy.results.returned);
    expect(receipt(html, 1)).toContain(copy.results.earlierPreview);
    expect(receipt(html, 2)).toContain(copy.results.waiting);
    expect(receipt(html, 2)).toContain(copy.results.currentPreview);
    expect(commit).toHaveBeenCalledTimes(2);
    reply.resolve(confirmed);
    await second;
    html = await renderPage(controller);
    expect(receipt(html, 1)).toBe('');
    expect(receipt(html, 2)).toContain(copy.results.succeeded.replace('{{count}}', '1'));
    expect(receipt(html, 2)).toContain(copy.results.failed.replace('{{count}}', '0'));
    expect(receipt(html, 2)).not.toContain(copy.results.waiting);
  });

  it('assigns another local number to an explicit submission from the same available preview', async () => {
    const { controller, commit } = setup();
    await loadFile(controller);
    await controller.runPreview();
    const generation = controller.getSnapshot().generation;
    commit.mockResolvedValueOnce(confirmed);
    await controller.runCommit();

    const next = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(next.promise);
    const inFlight = controller.runCommit();
    expect(controller.getSnapshot().generation).toBe(generation);
    expect(controller.getSnapshot().pendingSubmission?.generation).toBe(generation);
    const html = await renderPage(controller);
    expect(receipt(html, 1)).toContain(copy.results.latest);
    expect(receipt(html, 2)).toContain(copy.results.waiting);
    expect(commit).toHaveBeenCalledTimes(2);
    next.resolve(confirmed);
    await inFlight;
    expect(receipt(await renderPage(controller), 1)).toBe('');
  });

  it.each(['rejects', 'throws during dispatch'] as const)('reports the outcome as unconfirmed when the adapter %s', async (path) => {
    const { controller, commit } = setup();
    await loadFile(controller);
    await controller.runPreview();
    const observed: (number | undefined)[] = [];
    const unsubscribe = controller.subscribe(() => observed.push(controller.getSnapshot().pendingSubmission?.number));
    const problem = new Error('fixture-private-transport-error');
    const reply = deferred<BatchRoutesResponse>();
    if (path === 'rejects') commit.mockReturnValueOnce(reply.promise);
    else commit.mockImplementationOnce(() => { throw problem; });
    const dispatched = controller.runCommit();
    if (path === 'rejects') {
      expect(receipt(await renderPage(controller), 1)).toContain(copy.results.waiting);
      reply.reject(problem);
    }
    await dispatched;
    unsubscribe();
    expect(observed.includes(1)).toBe(path === 'rejects');
    const card = receipt(await renderPage(controller), 1);
    expect(card).toContain(copy.results.requestUnconfirmed);
    expect(card).not.toContain(copy.results.returned);
    expect(card).not.toContain(copy.results.waiting);
    expect(card).not.toContain(copy.errors.UNAVAILABLE);
    expect(card).not.toContain(problem.message);
    expect(commit).toHaveBeenCalledTimes(1);
  });

  it.each([
    { label: 'empty', results: [] },
    { label: 'out-of-range item', results: [{ index: 4, ok: true }] },
    { label: 'duplicate item', results: [{ index: 0, ok: true }, { index: 0, ok: true }] },
  ])('does not manufacture per-item facts from an unavailable response ($label)', async ({ results }) => {
    const { controller, commit } = setup();
    await loadFile(controller);
    await controller.runPreview();
    commit.mockResolvedValueOnce({ mode: 'best_effort', results });
    await controller.runCommit();
    const card = receipt(await renderPage(controller), 1);
    expect(card).toContain(copy.results.responseUnconfirmed);
    expect(card).not.toContain(copy.results.returned);
    expect(card).not.toContain(copy.results.itemOk);
    expect(commit).toHaveBeenCalledTimes(1);
  });

  const firstOk = { index: 0, ok: true };
  const secondOk = { index: 1, ok: true };
  const secondFailed = { index: 1, ok: false };
  const privateError = { code: 'FORBIDDEN', message: 'fixture-private-error', details: { field: 'fixture-private-field' } };

  it.each([
    { label: 'partial nonempty', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk] } },
    { label: 'extra item', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, secondOk, { index: 2, ok: true }] } },
    { label: 'duplicate in an exact-length response', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, firstOk] } },
    { label: 'out-of-range in an exact-length response', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, { ...secondOk, index: 2 }] } },
    { label: 'fractional index', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, { ...secondOk, index: 0.5 }] } },
    { label: 'non-boolean item', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, { ...secondOk, ok: 'fixture-private-invalid-bool' }] } },
    { label: 'omitted mode', mode: 'best_effort', response: { results: [firstOk, secondOk] } },
    { label: 'wrong mode for best-effort', mode: 'best_effort', response: { mode: 'atomic', results: [firstOk, secondOk] } },
    { label: 'wrong mode for atomic', mode: 'atomic', response: { mode: 'best_effort', results: [firstOk, secondOk] } },
    { label: 'atomic partial failure', mode: 'atomic', response: { mode: 'atomic', results: [firstOk, secondFailed] } },
    { label: 'atomic all failed', mode: 'atomic', response: { mode: 'atomic', results: [{ index: 0, ok: false }, secondFailed] } },
    { label: 'best-effort success with a contradictory error', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, { ...secondOk, error: privateError }] } },
    { label: 'best-effort failure with a contradictory route id', mode: 'best_effort', response: { mode: 'best_effort', results: [firstOk, { ...secondFailed, route_id: 'fixture-private-invalid-id' }] } },
    { label: 'atomic success with a contradictory error', mode: 'atomic', response: { mode: 'atomic', results: [firstOk, { ...secondOk, error: privateError }] } },
  ] satisfies { label: string; mode: BatchMode; response: unknown }[])('does not confirm an incompatible receipt ($label)', async ({ mode, response }) => {
    const { controller, preview, commit } = setup();
    const data = { ...outcome('synthetic preview'), items: [acceptedItem, acceptedItem] };
    preview.mockResolvedValueOnce(data);
    await loadFile(controller);
    await controller.runPreview();
    controller.setMode(mode);
    commit.mockResolvedValueOnce(response as BatchRoutesResponse);
    await controller.runCommit();
    const card = receipt(await renderPage(controller), 1);
    expect(card).toContain(copy.results.responseUnconfirmed);
    expect(card).not.toContain(copy.results.returned);
    expect(card).not.toContain(copy.results.itemOk);
    expect(card).not.toContain('fixture-private-');
    expect(commit).toHaveBeenCalledTimes(1);
    expect(commit.mock.lastCall?.[0]).toBe(data.items);
    expect(commit.mock.lastCall?.[1]).toBe(mode);
  });

  it('confirms a complete all-success atomic response in its returned order and original dispatched mode', async () => {
    const { controller, preview, commit } = setup();
    const data = { ...outcome('synthetic preview'), items: [acceptedItem, acceptedItem] };
    preview.mockResolvedValueOnce(data);
    await loadFile(controller);
    await controller.runPreview();
    controller.setMode('atomic');
    const reply = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(reply.promise);
    const dispatched = controller.runCommit();
    controller.setMode('best_effort');
    reply.resolve({ mode: 'atomic', results: [secondOk, firstOk] });
    await dispatched;

    const card = receipt(await renderPage(controller), 1);
    expect(card).toContain(copy.results.modeAtomic);
    expect(card).toContain(copy.results.returned);
    expect(card).toContain(copy.results.succeeded.replace('{{count}}', '2'));
    expect(card).toContain(copy.results.failed.replace('{{count}}', '0'));
    expect(card).toContain('#2</span>');
    expect(card).toContain('#1</span>');
    expect(card.indexOf('#2</span>')).toBeLessThan(card.indexOf('#1</span>'));
    expect(commit).toHaveBeenCalledWith(data.items, 'atomic');
  });

  it.each([
    { kind: 'HTTP error', code: 'FORBIDDEN', status: 403 },
    { kind: 'transport exception', code: 'NETWORK_ERROR', status: 0 },
  ])('does not treat an atomic $kind as an item receipt', async ({ kind, code, status }) => {
    const { controller, commit } = setup();
    await loadFile(controller);
    await controller.runPreview();
    controller.setMode('atomic');
    const raw = kind === 'HTTP error'
      ? Promise.resolve({ response: new Response(null, { status }), error: privateError })
      : Promise.reject(new Error('fixture-private-transport-cause'));
    // Serialize nothing and never call fetch: exercise the same unwrap boundary with an in-memory response only.
    const reply = unwrapApiData<BatchRoutesResponse>(raw);
    commit.mockReturnValueOnce(reply);
    const dispatched = controller.runCommit();
    await expect(reply).rejects.toMatchObject({ code, status });
    await dispatched;
    const card = receipt(await renderPage(controller), 1);
    expect(card).toContain(copy.results.requestUnconfirmed);
    expect(card).not.toContain(copy.results.returned);
    expect(card).not.toContain(copy.results.responseUnconfirmed);
    expect(card).not.toContain('fixture-private-');
    expect(commit).toHaveBeenCalledTimes(1);
  });

  it('leaves no submission when an edit invalidates eligibility before adapter invocation', async () => {
    const { controller, commit } = setup();
    await loadFile(controller);
    await controller.runPreview();
    let edited = false;
    const unsubscribe = controller.subscribe(() => {
      if (controller.getSnapshot().committing && !edited) {
        edited = true;
        controller.updatePlacement({ pinnedNodeId: '' });
      }
    });
    await controller.runCommit();
    unsubscribe();
    expect(edited).toBe(true);
    expect(commit).not.toHaveBeenCalled();
    expect(await renderPage(controller)).not.toContain(copy.results.title);
    expect(controller.getSnapshot().pendingSubmission).toBeNull();
    expect(controller.getSnapshot().latestReceipt).toBeNull();
  });
});

it('rejects an earlier confirmation after a mode change or a fresh preview', async () => {
  const { controller, commit } = setup();
  await loadFile(controller);
  await controller.runPreview();
  const original = controller.getSnapshot().preview;
  controller.setMode('atomic');
  controller.setMode('best_effort');
  await controller.runCommit(original);
  const replacement = controller.getSnapshot().preview;
  await controller.runPreview();
  await controller.runCommit(replacement);
  expect(commit).not.toHaveBeenCalled();
  await controller.runCommit(controller.getSnapshot().preview);
  expect(commit).toHaveBeenCalledOnce();
});
