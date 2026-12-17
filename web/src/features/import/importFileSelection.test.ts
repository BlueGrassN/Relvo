import { describe, expect, it, vi } from 'vitest';
import type { BatchRoutesResponse, ImportPreviewOutcome, RouteCreateRequest } from './api';
import { createImportPreviewController, currentPreview, previewForCommit } from './importPreviewController';

const workspaceId = 'synthetic-workspace';
// Opaque in-memory preview item; the injected operations never call a server.
const item: RouteCreateRequest = {
  workspace_id: workspaceId, ingress_group_id: 'synthetic-group', remark: 'synthetic', tags: [], sort_order: 0,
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
const outcome: ImportPreviewOutcome = {
  format: 'realm', rows: [{ index: 0, targets: [], ok: true, warnings: [] }],
  report: { format: 'realm', total: 1, accepted: 1, rejected: 0, items: [{ index: 0, ok: true, warnings: [] }] },
  items: [item],
};

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function tracked(name: string) {
  const file = new File([], name);
  return { file, text: vi.spyOn(file, 'text').mockResolvedValue('[[endpoints]]'), bytes: vi.spyOn(file, 'arrayBuffer') };
}

function setup() {
  type Operations = Parameters<typeof createImportPreviewController>[0];
  const preview = vi.fn<Operations['previewImport']>().mockResolvedValue(outcome);
  const commit = vi.fn<Operations['commitImport']>();
  const controller = createImportPreviewController({ previewImport: preview, commitImport: commit });
  controller.updatePlacement({ workspaceId, ingressGroupId: 'synthetic-group' });
  return { controller, preview, commit };
}

describe('single-file selection in the import controller', () => {
  it.each([false, true])('rejects two files before reading either, retaining no old preview (reversed=%s)', async (reverse) => {
    const { controller, preview, commit } = setup();
    await controller.selectFile(new File([], 'earlier.toml'));
    await controller.runPreview();
    expect(previewForCommit(controller.getSnapshot())).toBe(outcome);

    const a = tracked('a.toml');
    const b = tracked('b.toml');
    await controller.selectFiles(reverse ? [b.file, a.file] : [a.file, b.file]);
    expect(controller.getSnapshot()).toMatchObject({
      inputs: { file: null }, fileProblem: 'multipleFiles', detected: null, preview: { status: 'idle' },
    });
    expect(previewForCommit(controller.getSnapshot())).toBeNull();
    for (const file of [a, b]) {
      expect(file.text).not.toHaveBeenCalled();
      expect(file.bytes).not.toHaveBeenCalled();
    }
    await controller.runPreview();
    await controller.runCommit();
    expect(preview).toHaveBeenCalledTimes(1);
    expect(commit).not.toHaveBeenCalled();

    await controller.selectFiles([a.file]);
    expect(controller.getSnapshot()).toMatchObject({ inputs: { file: a.file }, fileProblem: null });
    expect(a.text).toHaveBeenCalledTimes(1);
    await controller.runPreview();
    expect(preview.mock.lastCall?.[1]).toBe(a.file);
    expect(previewForCommit(controller.getSnapshot())).toBe(outcome);
  });

  it('keeps late detection and preview retired even if the exact old File is reselected', async () => {
    const { controller, preview, commit } = setup();
    const a = tracked('a.toml');
    const b = tracked('b.toml');
    const oldText = deferred<string>();
    const oldOutcome = deferred<ImportPreviewOutcome>();
    a.text.mockReturnValueOnce(oldText.promise).mockResolvedValueOnce('{}');
    preview.mockReturnValueOnce(oldOutcome.promise);
    const sniffing = controller.selectFiles([a.file]);
    const previewing = controller.runPreview();
    await controller.selectFiles([a.file, b.file]);
    expect(a.text).toHaveBeenCalledTimes(1); // The prior explicit selection only.
    expect(b.text).not.toHaveBeenCalled();

    await controller.selectFiles([a.file]);
    expect(controller.getSnapshot().detected).toBe('generic_json');
    oldText.resolve('[[endpoints]]');
    oldOutcome.resolve(outcome);
    await Promise.all([sniffing, previewing]);

    expect(controller.getSnapshot().detected).toBe('generic_json');
    expect(currentPreview(controller.getSnapshot())).toBeNull();
    expect(preview).toHaveBeenCalledTimes(1);
    expect(commit).not.toHaveBeenCalled();
  });

  it('does not cancel or relabel an already dispatched in-memory submission', async () => {
    const { controller, commit } = setup();
    const response = deferred<BatchRoutesResponse>();
    commit.mockReturnValueOnce(response.promise);
    await controller.selectFiles([new File([], 'earlier.toml')]);
    await controller.runPreview();
    const submission = controller.runCommit();
    const pending = controller.getSnapshot().pendingSubmission;
    expect(pending).not.toBeNull();

    const multiple = [new File([], 'a.toml'), new File([], 'b.toml')];
    await controller.selectFiles(multiple);
    expect(controller.getSnapshot().pendingSubmission).toBe(pending);
    expect(controller.getSnapshot().committing).toBe(true);
    expect(previewForCommit(controller.getSnapshot())).toBeNull();
    response.resolve({ mode: 'best_effort', results: [{ index: 0, ok: true }] });
    await submission;
    const receipt = controller.getSnapshot().latestReceipt;
    expect(receipt).toMatchObject({ submission: pending, status: 'received' });
    await controller.selectFiles(multiple);
    expect(controller.getSnapshot().latestReceipt).toBe(receipt);
    expect(commit).toHaveBeenCalledTimes(1);
  });
});
