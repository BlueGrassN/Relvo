import { Buffer } from 'node:buffer';
import { createInstance } from 'i18next';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import common from '../../locales/en/common.json';
import en from '../../locales/en/import.json';
import zhCommon from '../../locales/zh/common.json';
import zh from '../../locales/zh/import.json';
import { buildCreatePayload, emptyRouteForm, emptyTarget } from '../routes/routeForm';
import { commitImport, previewImport, type ImportPreviewOutcome } from './api';
import { ImportPage } from './ImportPage';
import { MAX_IMPORT_BYTES, type DirectTemplate, validateImportFile } from './importLogic';
import { inspectImportSource } from './importSource';
import {
  createImportPreviewController, currentPreview, previewForCommit, type ImportPreviewController,
} from './importPreviewController';

const { post, noTransport } = vi.hoisted(() => ({
  post: vi.fn<(path: string, init: { body: unknown }) => Promise<unknown>>(),
  noTransport: vi.fn(() => { throw new Error('unexpected network request'); }),
}));
vi.mock('@/app/shellContext', () => ({ useShellContext: () => ({ registerPaletteCommand: vi.fn() }) }));
vi.mock('@/features/auth/useSession', () => ({ useSession: () => ({ me: null }) }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '/fixture' }) }));
vi.mock('@/components/shared/FormField', () => vi.importActual('../../components/shared/FormField'));
vi.mock('@/components/shared/DataTable', () => vi.importActual('../../components/shared/DataTable'));
vi.mock('@/lib/utils', () => vi.importActual('../../lib/utils'));
vi.mock('../../api/client', async (load) => ({
  ...await load<typeof import('../../api/client')>(),
  apiClient: { POST: post, GET: noTransport },
}));

beforeEach(() => { post.mockReset(); vi.stubGlobal('fetch', noTransport); });
afterEach(() => { vi.unstubAllGlobals(); expect(noTransport).not.toHaveBeenCalled(); });

const resources = { en: { common, import: en }, zh: { common: zhCommon, import: zh } };
async function render(controller: ImportPreviewController, lng: keyof typeof resources = 'en') {
  const i18n = createInstance();
  await i18n.init({ lng, resources });
  return renderToStaticMarkup(<I18nextProvider i18n={i18n}><ImportPage controller={controller} /></I18nextProvider>);
}
function button(html: string, label: string) {
  const found = html.match(/<button\b[^>]*>[^<]*<\/button>/g)?.find((item) => item.endsWith('>' + label + '</button>'));
  if (!found) throw new Error('Missing button ' + label);
  return found;
}

const placement = {
  workspaceId: '00000000-0000-4000-8000-000000000001',
  ingressGroupId: '00000000-0000-4000-8000-000000000002',
  pinnedNodeId: '00000000-0000-4000-8000-000000000003',
  defaultProtocol: 'udp', allowPrivateLan: false,
};
const context = {
  workspace_id: placement.workspaceId, ingress_group_id: placement.ingressGroupId,
  pinned_ingress_node_id: placement.pinnedNodeId, default_protocol: 'udp', allow_private_lan: false,
};
const examples = { flux: '1.1.1.1:443|web|18080', nyanpass_legacy: 'web#18080#1.1.1.1#443' };

function outcome(format: DirectTemplate): ImportPreviewOutcome {
  const external_ref = format + ':udp:18080:' + placement.ingressGroupId + ':' + placement.pinnedNodeId;
  const item = {
    ...buildCreatePayload({
      ...emptyRouteForm(placement.workspaceId), ingress_group_id: placement.ingressGroupId,
      pinned_ingress_node_id: placement.pinnedNodeId, protocol: 'udp', port_mode: 'custom',
      listen_port_start: '18080', listen_port_end: '18080', remark: 'web',
      targets: [{ ...emptyTarget(), host: '1.1.1.1', port: '443' }],
    }),
    external_ref, metadata: { source_format: format, source_index: 1 },
  };
  const rejected = {
    index: 0, ok: false, warnings: [],
    error: {
      code: 'VALIDATION_FAILED' as const, message: 'fixture-private-error',
      request_id: 'r1', details: { field: 'target', reason_code: 'multiple_targets' },
    },
  };
  const accepted = { index: 1, ok: true, external_ref, warnings: [] };
  return {
    format, items: [item],
    rows: [
      { ...rejected, targets: [] },
      { ...accepted, remark: 'web', protocol: 'udp', listen: '18080', targets: ['1.1.1.1:443'] },
    ],
    report: {
      format, total: 2, rejected: 1, accepted: 1, items: [rejected, accepted],
      warnings: [{ code: 'direct_template', field: 'format', message: 'fixture-private-warning' }],
    },
  };
}
const ok = (data: unknown) => ({ data: { data }, response: new Response() });
function setup(format: keyof typeof examples) {
  const controller = createImportPreviewController({ previewImport, commitImport });
  controller.updatePlacement(placement);
  controller.selectFormat(format);
  const content = '\uFEFFfixture-private-source\r\n' + examples[format] + '\r\n';
  const file = new File([content], 'rules.TXT');
  return { controller, content, file };
}

describe.each(['flux', 'nyanpass_legacy'] as const)('explicit %s template', (format) => {
  it.each(['en', 'zh'] as const)('discloses limitations before selection and submits only after confirmation (%s)', async (lng) => {
    const { controller, content, file } = setup(format);
    const copy = resources[lng].import;
    const confirm = copy.templates.confirm.replace('{{protocol}}', 'UDP');
    const page = () => render(controller, lng);
    const before = await page();
    expect(before).toContain(copy.templates.directOnly);
    expect(before).toContain(copy.templates.limits);
    expect(before).toContain(copy.templates.mapping);
    expect(before).toContain(copy.templates.omitted);
    expect(before).not.toContain(confirm);
    expect(before).not.toContain(copy.format.noDetect);
    expect(before).toContain('accept=".txt,.json"');
    expect(before).toContain(examples[format]);
    expect(before).toContain('download="' + format + '.txt"');
    expect(before).toContain(encodeURIComponent(examples[format] + '\n'));
    expect(button(before, copy.commit)).toContain(' disabled=""');

    const text = vi.spyOn(file, 'text');
    const bytes = vi.spyOn(file, 'arrayBuffer');
    await controller.selectFile(file);
    expect(text).not.toHaveBeenCalled();
    expect(bytes).not.toHaveBeenCalled();
    expect(post).not.toHaveBeenCalled();
    controller.confirmTemplate(controller.getSnapshot().preview, true);
    const result = outcome(format);
    post.mockResolvedValueOnce(ok(result));
    await controller.runPreview();
    expect(post).toHaveBeenCalledWith('/api/v1/import/preview', { body: { format, content, context } });
    expect(bytes).toHaveBeenCalledOnce();
    const preview = await page();
    expect(preview).toContain(copy.warnings.direct_template_file);
    expect(preview).toContain(copy.templates.multipleTargets);
    expect(preview).toContain(confirm);
    expect(preview).not.toContain('fixture-private');
    expect(button(preview, copy.commit)).toContain(' disabled=""');
    await controller.runCommit();
    expect(post).toHaveBeenCalledOnce();

    controller.setMode('atomic');
    controller.confirmTemplate(controller.getSnapshot().preview, true);
    expect(button(await page(), copy.commit)).not.toContain(' disabled=""');
    controller.confirmTemplate(controller.getSnapshot().preview, false);
    await controller.runCommit();
    expect(post).toHaveBeenCalledOnce();
    controller.confirmTemplate(controller.getSnapshot().preview, true);
    post.mockResolvedValueOnce(ok({ mode: 'atomic', results: [{ index: 0, ok: true }] }));
    await Promise.all([controller.runCommit(), controller.runCommit()]);
    expect(post).toHaveBeenLastCalledWith('/api/v1/routes/batch', { body: { mode: 'atomic', items: result.items } });
    expect((post.mock.lastCall?.[1].body as { items: unknown }).items).toBe(result.items);
    expect(await page()).toContain(copy.results.previewRow.replace('{{number}}', '2'));
    await controller.runCommit();
    expect(post).toHaveBeenCalledTimes(2);
    expect(previewForCommit(controller.getSnapshot())).toBeNull();
  });

  it('retires confirmation across retries, mode changes, file reselection, placement edits and format changes', async () => {
    const { controller, file } = setup(format);
    const { getSnapshot, confirmTemplate, runPreview, runCommit } = controller;
    const same = outcome(format);
    post.mockResolvedValue(ok(same));
    await controller.selectFile(file);
    await runPreview();
    const previous = getSnapshot().preview;
    confirmTemplate(previous, true);
    expect(previewForCommit(getSnapshot())).toBe(same);
    await runPreview();
    confirmTemplate(previous, true);
    expect(previewForCommit(getSnapshot())).toBeNull();
    confirmTemplate(getSnapshot().preview, true);
    controller.setMode('atomic');
    const atomic = getSnapshot().preview;
    controller.setMode('best_effort');
    confirmTemplate(atomic, true);
    await runCommit();
    expect(post).toHaveBeenCalledTimes(2);
    confirmTemplate(getSnapshot().preview, true);
    await controller.selectFile(file);
    await runPreview();
    expect(previewForCommit(getSnapshot())).toBeNull();
    confirmTemplate(getSnapshot().preview, true);
    controller.updatePlacement({ defaultProtocol: 'tcp' });
    controller.updatePlacement(placement);
    await runCommit();
    expect(currentPreview(getSnapshot())).toBeNull();
    await runPreview();
    expect(previewForCommit(getSnapshot())).toBeNull();
    confirmTemplate(getSnapshot().preview, true);
    controller.selectFormat('realm');
    await runCommit();
    expect(currentPreview(getSnapshot())).toBeNull();
    expect(post).toHaveBeenCalledTimes(4);
  });

  it('rejects the wrong extension and oversized files before reading, and invalid UTF-8 before posting', async () => {
    const { controller } = setup(format);
    for (const file of [new File([], 'rules.sql'), new File([new Uint8Array(MAX_IMPORT_BYTES + 1)], 'rules.txt')]) {
      const bytes = vi.spyOn(file, 'arrayBuffer');
      const text = vi.spyOn(file, 'text');
      await controller.selectFiles([file]);
      expect(controller.getSnapshot().inputs.file).toBeNull();
      await expect(previewImport(format, file, context)).rejects.toThrow();
      expect(bytes).not.toHaveBeenCalled();
      expect(text).not.toHaveBeenCalled();
    }
    await controller.selectFile(new File([new Uint8Array([255])], 'invalid.txt'));
    await controller.runPreview();
    expect(await render(controller)).toContain(en.templates.encoding);
    expect(post).not.toHaveBeenCalled();
  });

  it('blocks a structured export renamed as text before posting', async () => {
    const { controller } = setup(format);
    const content = '{"fixture-private":true}';
    await controller.selectFile(new File([content], 'backup.txt'));
    await controller.runPreview();
    await controller.runCommit();
    expect(post).not.toHaveBeenCalled();
    const html = await render(controller);
    expect(html).toContain(en.templates.wrongText);
    expect(html).not.toContain('fixture-private');
  });

  it('explains file limits without exposing raw validation details', async () => {
    const { controller, file } = setup(format);
    await controller.selectFile(file);
    post.mockResolvedValueOnce({
      response: new Response(null, { status: 422 }),
      error: { code: 'VALIDATION_FAILED', message: 'fixture-private-error', request_id: 'r2', details: { format, reason_code: 'too_many_items' } },
    });
    await controller.runPreview();
    const html = await render(controller);
    expect(html).toContain(en.templates.fileError.replace('{{max}}', '2048'));
    expect(html).not.toContain('fixture-private');
    expect(button(html, en.commit)).toContain(' disabled=""');
  });

  it('keeps an unplaced preview readable and requires a new preview with a group or pin', async () => {
    const { controller, file } = setup(format);
    controller.updatePlacement({ ingressGroupId: '', pinnedNodeId: '  ' });
    const missing = outcome(format);
    delete missing.items[0].ingress_group_id;
    delete missing.items[0].pinned_ingress_node_id;
    post.mockResolvedValueOnce(ok(missing));
    await controller.selectFile(file);
    await controller.runPreview();
    const previous = controller.getSnapshot().preview;
    const html = await render(controller);
    expect(html).toContain(en.templates.ingressRequired);
    expect(html).toContain('1.1.1.1:443</td>');
    expect(html).not.toContain(en.templates.confirm.replace('{{protocol}}', 'UDP'));
    controller.confirmTemplate(previous, true);
    await controller.runCommit();
    expect(post).toHaveBeenCalledOnce();

    const placed = outcome(format);
    if (format === 'flux') {
      controller.updatePlacement({ pinnedNodeId: placement.pinnedNodeId });
      delete placed.items[0].ingress_group_id;
    } else {
      controller.updatePlacement({ ingressGroupId: placement.ingressGroupId });
      delete placed.items[0].pinned_ingress_node_id;
    }
    expect(currentPreview(controller.getSnapshot())).toBeNull();
    post.mockResolvedValueOnce(ok(placed));
    await controller.runPreview();
    controller.confirmTemplate(previous, true);
    expect(previewForCommit(controller.getSnapshot())).toBeNull();
    controller.confirmTemplate(controller.getSnapshot().preview, true);
    expect(previewForCommit(controller.getSnapshot())).toBe(placed);
  });

  it('does not offer confirmation if every row was rejected', async () => {
    const { controller, file } = setup(format);
    const data = outcome(format);
    data.items = [];
    data.rows.pop();
    data.report.items.pop();
    data.report.total = 1;
    data.report.accepted = 0;
    post.mockResolvedValueOnce(ok(data));
    await controller.selectFile(file);
    await controller.runPreview();
    controller.confirmTemplate(controller.getSnapshot().preview, true);
    await controller.runCommit();
    const html = await render(controller);
    expect(html).toContain(en.templates.multipleTargets);
    expect(html).not.toContain(en.templates.confirm.replace('{{protocol}}', 'UDP'));
    expect(post).toHaveBeenCalledOnce();
  });
});

// Pad realistic single-port routes to an exact wire size, including JSON escapes and non-ASCII names.
function sizedBatch(bytes: number) {
  const data = outcome('flux');
  const base = data.items[0];
  const count = Math.floor(bytes / (Buffer.byteLength(JSON.stringify(base)) + 120));
  const items = Array.from({ length: count }, (_, source_index) => {
    const port = 21000 + source_index;
    return {
      ...base, metadata: { source_format: 'flux', source_index }, remark: '规则"',
      listen_port_start: port, listen_port_end: port, matcher_value: String(port),
      external_ref: base.external_ref?.replace('18080', String(port)),
    };
  });
  const gap = bytes - Buffer.byteLength(JSON.stringify({ mode: 'atomic', items }));
  const rows = items.map((item, index) => {
    item.remark += 'a'.repeat(Math.floor(gap / count) + Number(index < gap % count));
    return { ...data.rows[1], index, external_ref: item.external_ref, remark: item.remark, listen: item.matcher_value };
  });
  const report = { ...data.report, items: rows, total: count, accepted: count, rejected: 0 };
  return { ...data, rows, report, items };
}

it.each([2_097_152, 2_097_153])('checks %i UTF-8 bytes against the current batch mode before dispatch', async (bytes) => {
  const { controller } = setup('flux');
  const data = sizedBatch(bytes);
  const text = data.items.map((item) => '1.1.1.1:443|' + item.remark + '|' + item.matcher_value).join('\n');
  expect(Buffer.byteLength(JSON.stringify({ mode: 'atomic', items: data.items }))).toBe(bytes);
  post.mockResolvedValueOnce(ok(data));
  await controller.selectFile(new File([text], 'rules.txt'));
  await controller.runPreview();
  expect(currentPreview(controller.getSnapshot())).toBe(data);
  expect(await render(controller, 'zh')).toContain(zh.templates.batchTooLarge);
  controller.confirmTemplate(controller.getSnapshot().preview, true);
  await controller.runCommit();
  expect(post).toHaveBeenCalledOnce();
  controller.setMode('atomic');
  controller.confirmTemplate(controller.getSnapshot().preview, true);
  post.mockResolvedValueOnce(ok({ mode: 'atomic', results: data.items.map((_, index) => ({ index, ok: true })) }));
  await controller.runCommit();
  expect(post).toHaveBeenCalledTimes(bytes === 2_097_152 ? 2 : 1);
});

it('leaves bracketed Flux IPv6 text to the server and labels the single target consistently', async () => {
  const { controller } = setup('flux');
  const endpoint = '[2606:4700:4700::1111]:443';
  const data = outcome('flux');
  data.items[0].targets[0].host = '2606:4700:4700::1111';
  data.rows[1].targets = [endpoint];
  await controller.selectFile(new File([endpoint + '|web|18080'], 'ipv6.txt'));
  expect(controller.getSnapshot().detected).toBeNull();
  post.mockResolvedValueOnce(ok(data));
  await controller.runPreview();
  expect(await render(controller)).toContain(endpoint);
  controller.confirmTemplate(controller.getSnapshot().preview, true);
  expect(previewForCommit(controller.getSnapshot())).toBe(data);
});

it.each(['nyanpass', 'aurora'] as const)('previews %s only after local checks and explicit selection', async (format) => {
  const { controller } = setup('flux');
  controller.selectFormat(format);
  const html = await render(controller);
  expect(html).not.toContain(en.errors.IMPORT_UNSUPPORTED_FORMAT);
  expect(button(html, en.preview)).not.toContain(' disabled=""');
  const file = new File(['{"secret":"fixture-private"}'], 'rules.json');
  const bytes = vi.spyOn(file, 'arrayBuffer');
  await controller.selectFile(file);
  expect(bytes).not.toHaveBeenCalled();
  await controller.runPreview();
  expect(bytes).toHaveBeenCalledOnce();
  expect(await render(controller)).toContain(en.templates.backup);
  expect(post).not.toHaveBeenCalled();
});

it.each([
  ['missing warning', (data) => { delete data.report.warnings; }],
  ['wrong format', (data) => { data.format = 'nyanpass_legacy'; }],
  ['missing provenance', (data) => { delete data.items[0].metadata; }],
  ['unexpected placement', (data) => { delete data.items[0].ingress_group_id; }],
  ['unexpected protocol', (data) => { data.items[0].protocol = 'tcp'; }],
  ['unexpected tunnel', (data) => { data.items[0].direction = 'reverse'; }],
  ['automatic port', (data) => { data.items[0].listen_port_start = 0; }],
  ['multiple targets', (data) => { data.items[0].targets.push(data.items[0].targets[0]); }],
  ['mislabelled target', (data) => { data.rows[1].targets = ['different.example:443']; }],
] satisfies [string, (data: ImportPreviewOutcome) => void][])('blocks inconsistent template preview with %s', async (_, change) => {
  const { controller, file } = setup('flux');
  const data = outcome('flux');
  change(data);
  post.mockResolvedValueOnce(ok(data));
  await controller.selectFile(file);
  await controller.runPreview();
  controller.confirmTemplate(controller.getSnapshot().preview, true);
  await controller.runCommit();
  expect(post).toHaveBeenCalledOnce();
  expect(currentPreview(controller.getSnapshot())).toBeNull();
  expect(await render(controller)).toContain(en.validation.templateMismatch);
});

it.each([
  ['flux', 'flux.txt'], ['flux', 'flvx.json'], ['nyanpass_legacy', 'nyanpass_legacy.txt'],
  ['nyanpass_legacy', 'nyanpass_legacy.json'], ['nyanpass', 'nyanpass.json'],
  ['aurora', 'aurora.json'], ['nyanpass', 'nyanpass.jsonl'], ['gost_v3', 'gost-v3.yaml'],
  ['realm', 'realm.toml'], ['generic_json', 'rules.json'], ['generic_csv', 'rules.csv'],
] as const)('offers a locally accepted sample for %s (%s)', async (format, filename) => {
  const controller = createImportPreviewController({ previewImport, commitImport });
  controller.selectFormat(format);
  const html = await render(controller);
  const file = [...html.matchAll(/download="([^"]+)" href="data:text\/plain;charset=utf-8,([^"]+)"/g)]
    .find(match => match[1] === filename);
  expect(file).toBeDefined();
  const text = decodeURIComponent(file![2]);
  expect(validateImportFile(filename, Buffer.byteLength(text), format)).toBeNull();
  expect(() => inspectImportSource(format, filename, text)).not.toThrow();
  expect(text).toContain('18080');
  expect(post).not.toHaveBeenCalled();
});
