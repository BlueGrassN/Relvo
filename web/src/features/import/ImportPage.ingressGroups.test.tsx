import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import copy from '../../locales/en/import.json';
import zhCopy from '../../locales/zh/import.json';
import { buildCreatePayload, emptyRouteForm } from '../routes/routeForm';
import type { NodeGroupResponse } from '../routes/routesApi';
import type { ImportPreviewOutcome } from './api';
import { ImportContextPanel, retainedIngressGroupLabel, type IngressGroups } from './ImportContextPanel';
import { createImportIngressSearch } from './ImportPage';
import { createImportPreviewController, previewForCommit, type ImportPreviewController } from './importPreviewController';

const { get, noTransport } = vi.hoisted(() => ({
  get: vi.fn<(path: string, init?: unknown) => Promise<unknown>>(),
  noTransport: vi.fn(() => { throw new Error('Unexpected transport'); }),
}));

vi.mock('@/app/shellContext', () => ({ useShellContext: noTransport }));
vi.mock('@/features/auth/useSession', () => ({ useSession: noTransport }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '/synthetic-import' }) }));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/components/shared/DataTable', () => ({ DataTable: () => null }));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { GET: get, POST: noTransport, PUT: noTransport, PATCH: noTransport, DELETE: noTransport },
}));

type GroupReadItem = Omit<NodeGroupResponse, 'role'> & { role?: string };
function group(n: number, name: string, role?: string): GroupReadItem {
  return {
    id: '00000000-0000-4000-8000-' + String(n).padStart(12, '0'), name,
    ...(role === undefined ? {} : { role }),
    billing_direction: 'both_sum', multiplier_mode: 'ingress_only',
    multiplier_bps: 10_000, overhead_factor_bps: 10_000, allow_private_targets: false,
  };
}

const egress = group(1, 'Egress only', 'egress');
const hybrid = group(2, 'Shared label', 'hybrid');
const relay = group(3, 'Relay', 'relay');
const wrongCase = group(4, 'Unexpected role casing', 'Ingress');
const future = group(5, 'Future role', 'future');
const missingRole = group(6, 'Absent role');
const ingress = group(200, 'Shared label', 'ingress');
const onPageTwo = group(201, 'Later ingress', 'ingress');
const firstPage = Object.freeze([
  egress, hybrid, relay, wrongCase, future, missingRole,
  ...Array.from({ length: 193 }, (_, i) => group(i + 7, 'More egress ' + i, 'egress')),
  ingress,
]);
const placement = {
  workspaceId: '00000000-0000-4000-8001-000000000001',
  pinnedNodeId: '00000000-0000-4000-8002-000000000001',
  defaultProtocol: 'udp',
  allowPrivateLan: true,
};
const file = new File([], 'synthetic.toml');

function page(items: readonly GroupReadItem[], total = items.length, pageNumber = 1) {
  return { response: new Response(), data: { data: { items, total, page: pageNumber, per_page: 200 } } };
}
const settle = () => new Promise<void>((resolve) => { setImmediate(resolve); });

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((accept) => { resolve = accept; });
  return { promise, resolve };
}

function fixture(ingressGroupId = '') {
  const result: ImportPreviewOutcome = {
    format: 'realm',
    rows: [{ index: 0, targets: [], ok: true, warnings: [] }],
    report: { format: 'realm', total: 1, accepted: 1, rejected: 0, items: [{ index: 0, ok: true, warnings: [] }] },
    items: [buildCreatePayload({ ...emptyRouteForm(placement.workspaceId), ingress_group_id: ingressGroupId, pinned_ingress_node_id: placement.pinnedNodeId })],
  };
  const preview = vi.fn<Parameters<typeof createImportPreviewController>[0]['previewImport']>().mockResolvedValue(result);
  const commit = vi.fn<Parameters<typeof createImportPreviewController>[0]['commitImport']>();
  const controller = createImportPreviewController({ previewImport: preview, commitImport: commit });
  controller.updatePlacement({ ...placement, ingressGroupId });
  return { controller, result, preview, commit };
}

function loadGroups(controller: ImportPreviewController) {
  const loaded = vi.fn<(groups: readonly NodeGroupResponse[]) => void>();
  const unavailable = vi.fn<() => void>();
  const search = createImportIngressSearch(controller, (result) => {
    if (result.status === 'ready') loaded(result.items);
    if (result.status === 'unavailable') unavailable();
  });
  void search.load();
  return { loaded, unavailable, dispose: search.cancel };
}

// Render the actual selector; the fixture exercises the same loader that the page uses.
async function renderPanel(groups: IngressGroups, ingressGroupId = '', lng = 'en') {
  const i18n = createInstance();
  await i18n.init({ lng, resources: { en: { import: copy }, zh: { import: zhCopy } } });
  return renderToStaticMarkup(
    <I18nextProvider i18n={i18n}>
      <ImportContextPanel
        {...placement}
        groups={groups} ingressGroupId={ingressGroupId} onGroupSearch={noTransport}
        onWorkspaceIdChange={noTransport} onIngressGroupIdChange={noTransport}
        onPinnedNodeIdChange={noTransport} onDefaultProtocolChange={noTransport}
        onAllowPrivateLanChange={noTransport}
      />
    </I18nextProvider>,
  );
}

async function optionsFor(groups: readonly NodeGroupResponse[]) {
  const html = await renderPanel({ status: 'ready', items: groups, q: '', page: 1, hasNext: true });
  const select = /<select\b[^>]*\bid="imp-group"[^>]*>([\s\S]*?)<\/select>/.exec(html)?.[1];
  if (select === undefined) throw new Error('Missing ingress group selector');
  return [...select.matchAll(/<option\b[^>]*\bvalue="([^"]*)"[^>]*>([^<]*)<\/option>/g)]
    .map((option) => [option[1], option[2]]);
}

beforeEach(() => {
  get.mockReset().mockRejectedValue(new Error('Unexpected extra group read'));
  noTransport.mockClear();
  vi.stubGlobal('fetch', noTransport);
});
afterEach(() => {
  vi.unstubAllGlobals();
  expect(noTransport).not.toHaveBeenCalled();
});

describe('import ingress group options from the existing first page', () => {
  afterEach(() => {
    expect(get.mock.calls).toEqual([['/api/v1/node-groups', { params: { query: { per_page: 200 } } }]]);
  });

  it('keeps both eligible roles in response order without fetching the next page', async () => {
    expect(firstPage).toHaveLength(200);
    get.mockResolvedValueOnce(page(firstPage, 201)).mockResolvedValueOnce(page([onPageTwo], 201, 2));
    const { loaded, unavailable } = loadGroups(fixture().controller);
    await settle();
    expect(loaded.mock.calls).toEqual([[[hybrid, ingress]]]);
    expect(unavailable).not.toHaveBeenCalled();
    const groups = loaded.mock.calls[0][0];
    expect(await optionsFor(groups)).toEqual([
      ['', copy.context.ingressGroupNone], [hybrid.id, hybrid.name], [ingress.id, ingress.name],
    ]);
  });

  it.each([egress, relay, wrongCase, future, missingRole])('clears a known ineligible selection ($name) and invalidates its ready preview', async ({ id }) => {
    const { controller, result, commit } = fixture(id);
    await controller.selectFile(file);
    await controller.runPreview();
    const before = controller.getSnapshot();
    expect(previewForCommit(before)).toBe(result);

    get.mockResolvedValueOnce(page(firstPage, 201));
    loadGroups(controller);
    await settle();
    const after = controller.getSnapshot();
    expect(after.inputs).toEqual({ ...before.inputs, ingressGroupId: '' });
    expect(after.generation).toBe(before.generation + 1);
    expect(previewForCommit(after)).toBeNull();
    await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();
  });

  it.each(['eligible', 'off-page', 'empty', 'forbidden'] as const)('preserves the selection and preview on an %s read', async (status) => {
    const { controller, result, commit } = fixture(status === 'eligible' ? hybrid.id : onPageTwo.id);
    await controller.selectFile(file);
    await controller.runPreview();
    const before = controller.getSnapshot();

    get.mockResolvedValueOnce(status === 'forbidden'
      ? { response: new Response(null, { status: 403 }), error: { code: 'FORBIDDEN', message: 'Synthetic denial' } }
      : status === 'empty' ? page([]) : page(firstPage, 201));
    const { loaded, unavailable } = loadGroups(controller);
    await settle();
    expect(controller.getSnapshot()).toBe(before);
    expect(previewForCommit(before)).toBe(result);
    if (status === 'forbidden') {
      expect(loaded).not.toHaveBeenCalled();
      expect(unavailable.mock.calls).toEqual([[]]);
    } else {
      expect(loaded.mock.calls).toEqual([[status === 'empty' ? [] : [hybrid, ingress]]]);
      expect(unavailable).not.toHaveBeenCalled();
    }
    expect(commit).not.toHaveBeenCalled();
  });

  it.each([false, true])('handles a selection changed after the read started (disposed=%s)', async (disposed) => {
    const { controller, result, preview, commit } = fixture(relay.id);
    controller.updatePlacement({ ingressGroupId: hybrid.id });
    const groupReply = deferred<ReturnType<typeof page>>();
    const previewReply = deferred<ImportPreviewOutcome>();
    get.mockReturnValueOnce(groupReply.promise);
    preview.mockReturnValueOnce(previewReply.promise);
    const { loaded, unavailable, dispose } = loadGroups(controller);
    controller.updatePlacement({ ingressGroupId: relay.id });
    await controller.selectFile(file);
    const oldPreview = controller.runPreview();
    const before = controller.getSnapshot();
    expect(before.preview.status).toBe('pending');
    expect(preview).toHaveBeenCalledWith('realm', file, {
      workspace_id: placement.workspaceId, pinned_ingress_node_id: placement.pinnedNodeId,
      default_protocol: placement.defaultProtocol, allow_private_lan: placement.allowPrivateLan,
      ingress_group_id: relay.id,
    });

    if (disposed) dispose();
    groupReply.resolve(page(firstPage, 201));
    await settle();
    if (disposed) {
      expect(controller.getSnapshot()).toBe(before);
      expect(loaded).not.toHaveBeenCalled();
    } else {
      expect(controller.getSnapshot().inputs).toEqual({ ...before.inputs, ingressGroupId: '' });
      expect(controller.getSnapshot().generation).toBe(before.generation + 1);
      expect(loaded.mock.calls).toEqual([[[hybrid, ingress]]]);
    }
    expect(unavailable).not.toHaveBeenCalled();
    previewReply.resolve(result);
    await oldPreview;
    expect(previewForCommit(controller.getSnapshot())).toBe(disposed ? result : null);
    if (!disposed) await controller.runCommit();
    expect(commit).not.toHaveBeenCalled();
  });
});

describe('import ingress group search', () => {
  it('labels only a matching retained ID with the literal name', () => {
    const selected = { id: onPageTwo.id, name: '华南 & 共享 + #? <literal>' };
    const hint = copy.context.groupNotReturned.replace('{{id}}', selected.id);
    const label = retainedIngressGroupLabel(selected.id, selected, hint);
    expect(label).toBe(selected.name + ' · ' + hint);
    const markup = renderToStaticMarkup(
      <select defaultValue={selected.id}><option value={selected.id}>{label}</option></select>,
    );
    expect(markup).toContain('华南 &amp; 共享 + #? &lt;literal&gt;');
    const otherHint = copy.context.groupNotReturned.replace('{{id}}', hybrid.id);
    expect(retainedIngressGroupLabel(hybrid.id, selected, otherHint)).toBe(otherHint);
    expect(retainedIngressGroupLabel(selected.id, null, hint)).toBe(hint);
  });

  const read = (q: string, page: number) => ['/api/v1/node-groups', { params: { query: { per_page: 200, q, page } } }];
  const forbidden = () => ({
    response: new Response(null, { status: 403 }), error: { code: 'FORBIDDEN', message: 'Synthetic denial' },
  });

  it('leaves one default read when setup is immediately replayed', async () => {
    const publish = vi.fn<(state: IngressGroups) => void>();
    const search = createImportIngressSearch(fixture().controller, publish);
    get.mockResolvedValueOnce(page(firstPage, 201));
    const first = search.load();
    search.cancel();
    await search.load();
    await first;
    expect(get.mock.calls).toEqual([['/api/v1/node-groups', { params: { query: { per_page: 200 } } }]]);
    expect(publish).toHaveBeenLastCalledWith({ status: 'ready', q: '', page: 1, hasNext: true, items: [hybrid, ingress] });
  });

  it('uses the directory total even when all 200 matches on page one are ineligible', async () => {
    const q = '共享 + 1';
    const first = Array.from({ length: 200 }, (_, i) => group(i + 1, q, 'egress'));
    const match = group(201, q, 'hybrid');
    const publish = vi.fn<(state: IngressGroups) => void>();
    const search = createImportIngressSearch(fixture().controller, publish);
    get.mockResolvedValueOnce(page(first, 201)).mockResolvedValueOnce(page([match], 201, 2));

    await search.load({ q: '  ' + q + '  ', page: 1 });
    expect(get.mock.calls).toEqual([read(q, 1)]);
    expect(publish).toHaveBeenLastCalledWith({ status: 'ready', q, page: 1, hasNext: true, items: [] });
    await search.load({ q, page: 2 });
    expect(get.mock.calls).toEqual([read(q, 1), read(q, 2)]);
    expect(publish).toHaveBeenLastCalledWith({ status: 'ready', q, page: 2, hasNext: false, items: [match] });
  });

  it.each(['success', 'denial'] as const)('discards an older %s even if the newer request is still pending', async (kind) => {
    const { controller, result, commit } = fixture(egress.id);
    await controller.selectFile(file);
    await controller.runPreview();
    const before = controller.getSnapshot();
    const publish = vi.fn<(state: IngressGroups) => void>();
    const search = createImportIngressSearch(controller, publish);
    const old = deferred<unknown>();
    const current = deferred<unknown>();
    get.mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
    const earlier = search.load({ q: 'Egress', page: 1 });
    old.resolve(kind === 'success' ? page([egress]) : forbidden());
    const later = search.load({ q: 'Shared', page: 1 });
    await earlier;
    expect(publish.mock.calls).toEqual([[{ status: 'loading' }], [{ status: 'loading' }]]);
    current.resolve(page([hybrid, ingress]));
    await later;
    expect(publish).toHaveBeenLastCalledWith({ status: 'ready', q: 'Shared', page: 1, hasNext: false, items: [hybrid, ingress] });
    expect(controller.getSnapshot()).toBe(before);
    expect(previewForCommit(before)).toBe(result);
    expect(get.mock.calls).toEqual([read('Egress', 1), read('Shared', 1)]);
    expect(commit).not.toHaveBeenCalled();
  });

  it.each(['en', 'zh'] as const)('retains a visible selected ID and the empty option across missing or denied results (%s)', async (lng) => {
    const labels = (lng === 'en' ? copy : zhCopy).context;
    const { controller } = fixture(onPageTwo.id);
    const before = controller.getSnapshot();
    const publish = vi.fn<(state: IngressGroups) => void>();
    const search = createImportIngressSearch(controller, publish);
    get.mockResolvedValueOnce(page([], 201)).mockResolvedValueOnce(forbidden());
    for (const q of ['absent', 'denied']) {
      await search.load({ q, page: 1 });
      const state = publish.mock.calls.at(-1)?.[0];
      if (!state) throw new Error('Missing group search state');
      const html = await renderPanel(state, onPageTwo.id, lng);
      expect(html).toContain('type="search"');
      expect(html).toContain(labels.groupSearchLabel);
      expect(html).toContain(labels.groupSearch);
      expect(html).toContain(q === 'absent' ? labels.groupNext : labels.groupsUnavailable);
      expect(html).toContain(labels.groupNotReturned.replace('{{id}}', onPageTwo.id));
      expect(html).toContain('<option value="">' + labels.ingressGroupNone + '</option>');
      expect(html).toContain('<option value="' + onPageTwo.id + '" selected="">');
      expect(controller.getSnapshot()).toBe(before);
    }
    expect(get.mock.calls).toEqual([read('absent', 1), read('denied', 1)]);
  });
});
