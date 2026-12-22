import { useEffect, useMemo, useState, type ReactNode, type RefObject } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowDown, ArrowUp, ArrowUpDown, Inbox, LoaderCircle } from 'lucide-react';
import { applyRowClick } from './selection';

export interface DataTableColumn<Row> {
  key: string;
  header: ReactNode;
  render: (row: Row) => ReactNode;
  /** Server sort value (`PageQuery.sort`); omitted = not sortable. Asc = value, desc = `-value`. */
  sortKey?: string;
}

/** Shared pagination from `dto/envelope.rs` takes page/per_page/q/sort and returns items/total/page/per_page. */
export interface DataTableProps<Row> {
  columns: readonly DataTableColumn<Row>[];
  data: readonly Row[];
  rowKey: (row: Row, index: number) => string;
  /** 1-based current page. */
  page: number;
  perPage: number;
  total: number;
  onPageChange: (page: number) => void;
  onPerPageChange?: (perPage: number) => void;
  perPageOptions?: readonly number[];
  loading?: boolean;
  /** Rendered in the error state; defaults to the localized generic message. */
  error?: ReactNode;
  /** Rendered in the empty state; defaults to the localized empty message. */
  empty?: ReactNode;
  /** Hide selection controls on read-only lists. */
  selectable?: boolean;
  /** Exclude restricted rows from both checkbox and Shift-range selection. */
  isRowSelectable?: (row: Row) => boolean;
  /** For large read-only lists, data contains only a fixed-height window. */
  viewport?: {
    ref: RefObject<HTMLDivElement | null>;
    offset: number;
    rowHeight: number;
    onScroll: (top: number, bottom: boolean) => void;
  };
  /**
   * Controlled selection; omit for internal state.
   * Persistence semantics (deliberate): selection is NOT cleared on
   * page/data change — keys may reference off-page rows and the
   * footer count includes them; controlled callers own pruning via
   * `onSelectionChange`. The Shift-range ANCHOR, however, resets on
   * every page/data change so ranges never span stale rows.
   */
  selectedKeys?: ReadonlySet<string>;
  onSelectionChange?: (selected: ReadonlySet<string>) => void;
  /** Current server sort value (e.g. `name` / `-name`); omit to hide sort affordances. */
  sort?: string;
  onSortChange?: (sort: string) => void;
}

const DEFAULT_PER_PAGE_OPTIONS = [20, 25, 30] as const;

/**
 * The caller fetches each page using `PageQuery` and `PageResponse`.
 * The table renders the rows, page controls and optional sort headers
 * (`field` or `-field`). Focusable native checkboxes support selecting a
 * range of rows with Shift.
 */
export function DataTable<Row>({
  columns,
  data,
  rowKey,
  page,
  perPage,
  total,
  onPageChange,
  onPerPageChange,
  perPageOptions = DEFAULT_PER_PAGE_OPTIONS,
  loading = false,
  error,
  empty,
  selectable = true,
  isRowSelectable,
  viewport,
  selectedKeys,
  onSelectionChange,
  sort,
  onSortChange,
}: DataTableProps<Row>) {
  const { t } = useTranslation('common');
  const [internalSelected, setInternalSelected] = useState<ReadonlySet<string>>(new Set());
  const [anchor, setAnchor] = useState<string | null>(null);
  const selected = selectedKeys ?? internalSelected;

  // Selection persists across pages (see props doc); the range anchor
  // does not — a stale anchor would range-select across replaced data.
  useEffect(() => {
    setAnchor(null);
  }, [page, data]);

  const orderedKeys = useMemo(() => data.map((row, index) => rowKey(row, index)), [data, rowKey]);
  const selectionKeys = useMemo(() => isRowSelectable
    ? orderedKeys.filter((_, index) => isRowSelectable(data[index]))
    : orderedKeys, [orderedKeys, data, isRowSelectable]);
  const totalPages = Math.max(1, Math.ceil(total / perPage));
  const spacer = (count: number) => viewport && count > 0 ? (
    <tr aria-hidden="true" className="rv-spacer">
      <td colSpan={columns.length + Number(selectable)} style={{ height: count * viewport.rowHeight }} />
    </tr>
  ) : null;

  const applySelection = (key: string, shiftKey: boolean) => {
    const result = applyRowClick(selected, anchor, key, selectionKeys, shiftKey);
    setAnchor(result.anchor);
    if (selectedKeys === undefined) setInternalSelected(result.selected);
    onSelectionChange?.(result.selected);
  };

  const toggleSort = (sortKey: string) => {
    if (!onSortChange) return;
    onSortChange(sort === sortKey ? `-${sortKey}` : sortKey);
  };

  return (
    <div className="rv-card overflow-hidden">
      <div ref={viewport?.ref} className={viewport ? 'overflow-x-auto rv-window' : 'overflow-x-auto'}
        tabIndex={viewport ? 0 : undefined}
        onScroll={viewport ? ({ currentTarget: el }) =>
          viewport.onScroll(el.scrollTop, el.scrollTop + el.clientHeight >= el.scrollHeight - 1) : undefined}>
        <table className="rv-table" aria-busy={loading} aria-rowcount={viewport ? total + 1 : undefined}>
          <thead>
            <tr>
              {selectable && <th scope="col" className="w-10">
                <span className="sr-only">{t('table.selectRow')}</span>
              </th>}
              {columns.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  aria-sort={
                    column.sortKey && sort === column.sortKey
                      ? 'ascending'
                      : column.sortKey && sort === `-${column.sortKey}`
                        ? 'descending'
                        : undefined
                  }
                >
                  {column.sortKey && onSortChange ? (
                    <button
                      type="button"
                      onClick={() => toggleSort(column.sortKey ?? '')}
                      className="inline-flex items-center gap-1.5 hover:text-primary"
                    >
                      {column.header}
                      {sort === column.sortKey ? <ArrowUp size={14} aria-hidden />
                        : sort === `-${column.sortKey}` ? <ArrowDown size={14} aria-hidden />
                        : <ArrowUpDown size={14} aria-hidden />}
                    </button>
                  ) : (
                    column.header
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {viewport && spacer(viewport.offset)}
            {loading ? (
              <tr>
                <td colSpan={columns.length + Number(selectable)} className="text-muted-foreground">
                  <div className="rv-empty" role="status">
                    <LoaderCircle className="animate-spin text-primary" size={22} aria-hidden />
                    {t('table.loading')}
                  </div>
                </td>
              </tr>
            ) : error ? (
              <tr>
                <td colSpan={columns.length + Number(selectable)}>
                  <span role="alert" className="text-danger">
                    {error}
                  </span>
                </td>
              </tr>
            ) : data.length === 0 ? (
              <tr>
                <td colSpan={columns.length + Number(selectable)} className="text-muted-foreground">
                  <div className="rv-empty">
                    {empty ?? <><Inbox size={26} aria-hidden />{t('table.empty')}</>}
                  </div>
                </td>
              </tr>
            ) : (
              data.map((row, index) => {
                const key = orderedKeys[index] ?? String(index);
                const allowed = !isRowSelectable || isRowSelectable(row);
                const isSelected = allowed && selected.has(key);
                return (
                  <tr
                    key={key}
                    aria-rowindex={viewport ? viewport.offset + index + 2 : undefined}
                    style={viewport ? { height: viewport.rowHeight } : undefined}
                    aria-selected={selectable ? isSelected : undefined}
                  >
                    {selectable && <td>
                      <input
                        type="checkbox"
                        disabled={!allowed}
                        checked={isSelected}
                        aria-label={t('table.selectRow')}
                        className="block size-4"
                        onClick={(event) => applySelection(key, event.shiftKey)}
                        onChange={() => {
                          // Click handler owns shift semantics; keep React controlled-input happy.
                        }}
                      />
                    </td>}
                    {columns.map((column) => (
                      <td key={column.key}>
                        {viewport && column.key !== columns[0].key ? <div>{column.render(row)}</div> : column.render(row)}
                      </td>
                    ))}
                  </tr>
                );
              })
            )}
            {viewport && spacer(total - viewport.offset - data.length)}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-3 text-xs text-muted-foreground">
        <span>
          {selectable && selected.size > 0 ? `${t('table.selectedCount', { count: selected.size })} · ` : ''}
          {t('table.pageInfo', { page, totalPages, total })}
        </span>
        <div className="flex flex-wrap items-center gap-2">
          {onPerPageChange ? (
            <label className="flex items-center gap-1.5">
              <span>{t('table.perPage')}</span>
              <select
                value={perPage}
                onChange={(event) => onPerPageChange(Number(event.target.value))}
                className="rv-field rv-select-compact"
              >
                {perPageOptions.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
          {(page > 1 || totalPages > 1) && <>
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => onPageChange(page - 1)}
            className="rv-btn min-h-8 px-2.5 py-1 text-xs"
          >
            {t('table.previousPage')}
          </button>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => onPageChange(page + 1)}
            className="rv-btn min-h-8 px-2.5 py-1 text-xs"
          >
            {t('table.nextPage')}
          </button>
          </>}
        </div>
      </div>
    </div>
  );
}
