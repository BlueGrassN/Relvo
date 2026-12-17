import { expect, it, vi } from 'vitest';
import { buildCreatePayload, emptyRouteForm, emptyTarget } from '../routes/routeForm';
import type { ImportPreviewOutcome } from './api';
import { createImportPreviewController, previewForCommit } from './importPreviewController';

function result(protocol: 'tcp' | 'udp' | 'tcp_udp', host: string): ImportPreviewOutcome {
  const item = buildCreatePayload({
    ...emptyRouteForm('workspace'), ingress_group_id: 'group', protocol, port_mode: 'custom',
    listen_port_start: '8080', listen_port_end: '8080', targets: [{ ...emptyTarget(), host, port: '443' }],
  });
  const row = { index: 0, ok: true, warnings: [] };
  return {
    format: 'realm', rows: [{ ...row, protocol, targets: [host + ':443'] }], items: [item],
    report: { format: 'realm', total: 1, accepted: 1, rejected: 0, items: [row] },
  };
}

it.each(['udp', 'tcp_udp'] as const)('blocks a stale accepted %s domain during preview and before commit', async protocol => {
  const data = result(protocol, 'example.org');
  const commit = vi.fn();
  const controller = createImportPreviewController({ previewImport: async () => data, commitImport: commit });
  controller.updatePlacement({ workspaceId: 'workspace', ingressGroupId: 'group' });
  await controller.selectFile(new File([], 'demo.toml'));
  await controller.runPreview();
  expect(controller.getSnapshot().preview).toMatchObject({ status: 'failed', feedback: { key: 'templates.udpTarget' } });
  await controller.runCommit();
  expect(commit).not.toHaveBeenCalled();
  data.items[0].targets[0].host = '1.1.1.1';
  await controller.runPreview();
  expect(previewForCommit(controller.getSnapshot())).toBe(data);
  data.items[0].targets[0].host = 'example.org';
  await controller.runCommit();
  expect(commit).not.toHaveBeenCalled();
});

it('still permits TCP hostnames', async () => {
  const data = result('tcp', 'example.org');
  const controller = createImportPreviewController({ previewImport: async () => data, commitImport: vi.fn() });
  controller.updatePlacement({ workspaceId: 'workspace', ingressGroupId: 'group' });
  await controller.selectFile(new File([], 'demo.toml'));
  await controller.runPreview();
  expect(previewForCommit(controller.getSnapshot())).toBe(data);
});
