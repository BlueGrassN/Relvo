import { Download } from 'lucide-react';
import { useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { DataTable, type DataTableColumn } from '@/components/shared/DataTable';
import {
  PREVIEW_ROW_FILTERS,
  conflictingRow,
  errorKeyForCode,
  groupPreviewRows,
  summarizeRows,
  rowErrorKey,
  warningKeyForCode,
  type ImportWarning,
  type PreviewRow,
  type PreviewRowFilter,
} from './importLogic';
import { downloadCsv, previewCsv, previewStatus } from './importResults';

const PREVIEW_ROWS_PER_PAGE = 20;
const ROW_HEIGHT = 64;

export interface ImportPreviewTableProps {
  rows: readonly PreviewRow[];
  fileWarnings?: ReadonlyArray<Pick<ImportWarning, 'code'>>;
  total: number;
  accepted: number;
  rejected: number;
}

/**
 * Dry-run preview table (server parse results only — this component
 * renders whatever the preview seam returned; it parses nothing).
 * Status is icon + localized text (never color alone); per-item
 * errors and warnings render inside their row, localized by frozen
 * code / landed warning code, naming fields only — never source
 * secret values. The `<pre>` highlight below is derived solely from
 * these mapped fields (no source text, no syntax parser).
 */
export function ImportPreviewTable({ rows, fileWarnings, total, accepted, rejected }: ImportPreviewTableProps) {
  const { t } = useTranslation('import');
  // ImportPage keys this by preview generation so filter, page and selection never carry over.
  const [{ filter, page, offset }, setView] = useState<{ filter: PreviewRowFilter; page: number; offset: number }>({
    filter: 'all', page: 1, offset: 0,
  });
  const viewport = useRef<HTMLDivElement>(null);
  const fileWarningsId = useId();
  const filterName = useId();

  // Group by allowlisted translation key, never by a source field, message or raw code.
  const fileWarningCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const { code } of fileWarnings ?? []) {
      const key = warningKeyForCode(code);
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return counts;
  }, [fileWarnings]);

  const rowsByFilter = useMemo(() => groupPreviewRows(rows), [rows]);
  const matchingRows = rowsByFilter[filter];
  const virtual = matchingRows.length > 100;
  const pageRows = useMemo(
    () => matchingRows.slice(offset, offset + PREVIEW_ROWS_PER_PAGE),
    [matchingRows, offset],
  );
  const detailColumn = useMemo(() => matchingRows.some(row => !row.ok || row.warnings.length || row.limits), [matchingRows]);
  function scroll(top: number, bottom: boolean) {
    const row = Math.max(0, Math.floor(top / ROW_HEIGHT));
    const target = Math.min(Math.max(row - 3, 0), matchingRows.length - PREVIEW_ROWS_PER_PAGE);
    const next = bottom ? Math.ceil(matchingRows.length / PREVIEW_ROWS_PER_PAGE)
      : Math.floor(row / PREVIEW_ROWS_PER_PAGE) + 1;
    if (next !== page || target !== offset) setView({ filter, page: next, offset: target });
  }
  const summary = useMemo(() => summarizeRows(rows), [rows]);

  const detailFor = (row: PreviewRow): string => {
    if (!row.ok && row.error) {
      const number = conflictingRow(row);
      if (number !== undefined) return t('previewTable.duplicateRow', { number });
      const rowKey = rowErrorKey(row.error, fileWarningCounts.has('warnings.direct_template'));
      const base = rowKey ? t(rowKey)
        : t(errorKeyForCode(row.error.code), row.error.details?.field ? { field: row.error.details.field } : {});
      return row.error.request_id ? `${base} (${row.error.request_id})` : base;
    }
    const labels: string[] = [];
    if (row.ok && row.limits) {
      const { up, down, traffic, expires } = row.limits;
      for (const [key, value] of [['up', up], ['down', down], ['traffic', traffic]] as const) {
        if (value != null && Number.isSafeInteger(value) && value >= 0) {
          labels.push(t(`previewTable.${key}`, { value: String(value) }));
        }
      }
      if (typeof expires === 'string' && Number.isFinite(Date.parse(expires))) {
        labels.push(t('previewTable.expires', { value: new Date(expires).toISOString() }));
      }
    }
    return labels.join(' · ') || '—';
  };

  const columns: DataTableColumn<PreviewRow>[] = [
    { key: 'index', header: t('previewTable.columns.index'), render: (r) => r.index + 1 },
    {
      key: 'status',
      header: t('previewTable.columns.status'),
      render: (r) =>
        r.ok ? (
          <span className="rv-badge whitespace-nowrap bg-accent/10 text-accent">✓ {t('previewTable.accepted')}</span>
        ) : (
          <span className="rv-badge whitespace-nowrap bg-danger/10 text-danger">✗ {t(previewStatus(r))}</span>
        ),
    },
    { key: 'name', header: t('previewTable.columns.name'), render: (r) => r.remark ?? '—' },
    { key: 'listen', header: t('previewTable.columns.listen'), render: (r) => r.listen ?? '—' },
    { key: 'protocol', header: t('previewTable.columns.protocol'), render: (r) => r.protocol?.toUpperCase().replace('_', '+') ?? '—' },
    {
      key: 'targets',
      header: t('previewTable.columns.targets'),
      render: (r) => (r.targets.length ? r.targets.join(', ') : '—'),
    },
    {
      key: 'detail',
      header: t('previewTable.columns.detail'),
      render: (r) => (
        <span className="space-y-1">
          <span className={r.ok ? 'text-muted-foreground' : 'text-danger'}>{detailFor(r)}</span>
          {r.warnings.map((w, i) => (
            <span key={i} className="block text-xs text-warning">
              ⚠ {t(warningKeyForCode(w.code), { field: w.field })}
            </span>
          ))}
        </span>
      ),
    },
  ];

  return (
    <section aria-label={t('preview')} className="rv-enter rv-card imp-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="imp-heading">{t('preview')}</h2>
        {rows.length > 0 && (
          <button type="button" className="rv-btn imp-preview-download"
            onClick={() => downloadCsv('import-preview.csv', previewCsv(rows, fileWarningCounts.has('warnings.direct_template'), t))}>
            <Download size={16} aria-hidden />{t('export.preview')}
          </button>
        )}
      </div>
      <p role="status" className="text-sm text-muted-foreground">
        {t('previewTable.summary.total', { count: total ?? summary.total })} ·{' '}
        {t('previewTable.summary.accepted', { count: accepted ?? summary.accepted })} ·{' '}
        {t('previewTable.summary.rejected', { count: rejected ?? summary.rejected })}
      </p>
      {fileWarningCounts.size > 0 && (
        <section aria-labelledby={fileWarningsId} className="imp-warning">
          <h3 id={fileWarningsId} className="font-medium">{t('previewTable.fileWarnings')}</h3>
          <ul className="mt-1 list-disc pl-5">
            {Array.from(fileWarningCounts, ([key, count]) => (
              <li key={key}>{t(key, { context: 'file', count })}</li>
            ))}
          </ul>
        </section>
      )}
      <fieldset hidden={!rowsByFilter.warnings.length && !rowsByFilter.rejected.length} className="space-y-1">
        <legend className="text-sm font-medium">{t('previewTable.filters.label')}</legend>
        <div className="imp-radios">
          {PREVIEW_ROW_FILTERS.filter(option => option !== 'conflicts' || rowsByFilter.conflicts.length).map((option) => (
            <label key={option} className="flex items-center gap-1.5 text-sm">
              <input
                type="radio"
                name={filterName}
                value={option}
                checked={filter === option}
                className="accent-primary"
                onChange={() => setView({ filter: option, page: 1, offset: 0 })}
              />
              {t(`previewTable.filters.${option}`, { count: rowsByFilter[option].length })}
            </label>
          ))}
        </div>
      </fieldset>
      <DataTable<PreviewRow>
        key={filter}
        selectable={false}
        viewport={virtual ? { ref: viewport, offset, rowHeight: ROW_HEIGHT, onScroll: scroll } : undefined}
        columns={columns.filter(({ key }) => key !== 'detail' || detailColumn)}
        data={pageRows}
        rowKey={(row) => String(row.index)}
        page={page}
        perPage={PREVIEW_ROWS_PER_PAGE}
        total={matchingRows.length}
        onPageChange={(nextPage) => {
          const start = (nextPage - 1) * PREVIEW_ROWS_PER_PAGE;
          if (virtual && viewport.current) viewport.current.scrollTop = start * ROW_HEIGHT;
          else setView({ filter, page: nextPage, offset: start });
        }}
        empty={filter === 'all' ? t('previewTable.summary.total', { count: 0 }) : t('previewTable.filters.empty')}
      />
      {pageRows.length > 0 && (
        <details>
          <summary className="mb-1 text-sm text-primary">{t('previewTable.highlightTitle')}</summary>
          <pre className="max-h-64 overflow-auto rounded-xl bg-background p-4 text-xs leading-5">
            {pageRows
              .map((r) => {
                const status = r.ok ? t('previewTable.accepted') : t('previewTable.rejected');
                return `${r.index + 1}: ${status} ${r.listen ?? '—'} → ${(r.targets ?? []).join(', ') || '—'}${r.external_ref ? ` [${r.external_ref}]` : ''}`;
              })
              .join('\n')}
          </pre>
        </details>
      )}
    </section>
  );
}
