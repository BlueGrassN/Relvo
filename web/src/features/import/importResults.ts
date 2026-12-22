import type { TFunction } from 'i18next';
import {
  conflictingRow, errorKeyForCode, isPreviewConflict, rowErrorKey, warningKeyForCode,
  type PreviewRow,
} from './importLogic';
import type { ImportReceipt } from './importPreviewController';

type Translate = TFunction<'import'>;

export function previewStatus(row: PreviewRow): string {
  return row.ok ? 'previewTable.accepted' : isPreviewConflict(row) ? 'previewTable.conflict' : 'previewTable.rejected';
}

// Export only trusted labels and numeric positions. Never export the source,
// destinations, identifiers, request IDs, raw fields or server messages.
export function previewProblem(row: PreviewRow, directTemplate: boolean, t: Translate): string {
  if (row.ok || !row.error) return '';
  const number = conflictingRow(row);
  if (number !== undefined) return t('previewTable.duplicateRow', { number });
  const key = rowErrorKey(row.error, directTemplate);
  if (key) return t(key);
  return t(row.error.code === 'VALIDATION_FAILED' ? 'results.itemValidation' : errorKeyForCode(row.error.code));
}

function csv(rows: (string | number)[][]): string {
  const cell = (value: string | number) => {
    const text = String(value);
    const escaped = /^\s*[=+@-]/.test(text) ? "'" + text : text;
    return '"' + escaped.replaceAll('"', '""') + '"';
  };
  return '\uFEFF' + rows.map(row => row.map(cell).join(',')).join('\r\n') + '\r\n';
}

export function previewCsv(rows: readonly PreviewRow[], directTemplate: boolean, t: Translate): string {
  return csv([
    [t('export.previewRow'), t('previewTable.columns.status'), t('previewTable.columns.detail'), t('export.warnings')],
    ...rows.map(row => [
      Number.isSafeInteger(row.index) && row.index >= 0 ? row.index + 1 : '',
      t(previewStatus(row)), previewProblem(row, directTemplate, t),
      [...new Set(row.warnings.map(w => t(warningKeyForCode(w.code), { field: t('export.field') })))].join(' · '),
    ]),
  ]);
}

export function receiptCsv(receipt: Extract<ImportReceipt, { status: 'received' }>, t: Translate): string {
  const { submission, items } = receipt;
  const mode = t(submission.mode === 'atomic' ? 'results.modeAtomic' : 'results.modeBestEffort');
  return csv([
    [t('export.batch'), t('export.mode'), t('export.batchItem'), t('export.previewRow'), t('previewTable.columns.status'), t('previewTable.columns.detail')],
    ...items.map(item => [
      submission.number, mode, item.index + 1, item.previewIndex === undefined ? '' : item.previewIndex + 1,
      t(item.ok ? 'export.success' : 'export.failure'), t(item.key),
    ]),
  ]);
}

export function downloadCsv(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  try {
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
