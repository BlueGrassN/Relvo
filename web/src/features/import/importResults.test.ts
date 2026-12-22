import { createInstance } from 'i18next';
import { expect, it } from 'vitest';
import en from '../../locales/en/import.json';
import zh from '../../locales/zh/import.json';
import { conflictingRow, groupPreviewRows, type PreviewRow } from './importLogic';
import { previewCsv, receiptCsv } from './importResults';

const warning = { code: 'placement_unchecked', field: 'private-field', message: 'private-warning' };
const rejected: PreviewRow = {
  index: 24, ok: false, targets: [], warnings: [],
  error: { code: 'CONFLICT', message: 'private-error', request_id: 'private-request',
    details: { reason_code: 'duplicate_item', conflict_index: '2', field: 'private-field' } },
};

it.each(['en', 'zh'] as const)('exports every preview row and the matching receipt without private data in %s', async lng => {
  const i18n = createInstance();
  const copy = { en, zh }[lng];
  await i18n.init({ lng, resources: { [lng]: { import: copy } } });
  const t = i18n.getFixedT(lng, 'import');
  const rows: PreviewRow[] = Array.from({ length: 24 }, (_, index) => ({
    index, ok: true, remark: '=private-remark', external_ref: 'private-ref',
    targets: ['private-host:443'], warnings: index === 0 ? [warning, { ...warning, code: 'private-warning-code' }] : [],
  }));
  rows.push(rejected);
  const result = previewCsv(rows, false, t);
  expect(result.startsWith('\uFEFF')).toBe(true);
  expect(result.trim().split('\r\n')).toHaveLength(26);
  expect(result).toContain(copy.warnings.placement_unchecked);
  expect(result).toContain(copy.previewTable.duplicateRow.replace('{{number}}', '3'));
  expect(result).toContain('"25","' + copy.previewTable.conflict + '"');
  expect(result).not.toContain('private-');
  expect(groupPreviewRows(rows).conflicts).toEqual([rejected]);

  const csv = receiptCsv({
    status: 'received', submission: { number: 3, mode: 'best_effort', generation: 7 },
    items: [
      { index: 1, previewIndex: 23, ok: false, key: 'results.itemValidation' },
      { index: 0, previewIndex: undefined, ok: true, key: 'results.itemOk' },
    ],
  }, t);
  expect(csv).toContain('"3","' + copy.results.modeBestEffort + '","2","24","' + copy.export.failure + '"');
  expect(csv).toContain('"1","","' + copy.export.success + '"');
  expect(csv).toContain(copy.results.itemValidation);
  expect(csv).toContain(copy.results.itemOk);
});

it.each(['-1', '24', '3.5', '2e0', '', 'private', '1 ', '=2', '00'])('drops invalid duplicate positions (%s)', conflict_index => {
  expect(conflictingRow({ ...rejected, error: {
    code: 'CONFLICT', message: '', request_id: 'r3', details: { reason_code: 'duplicate_item', conflict_index },
  } })).toBeUndefined();
});
