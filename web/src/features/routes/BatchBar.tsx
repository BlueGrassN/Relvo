import { parseUint } from './routeValidate';
import { Panel, usePanel } from '../../components/shared/Panel';
import { Layers } from 'lucide-react';
import './rule-dialog.css';
import { useMemo, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { apiRequest } from '../../api/request';
import { getBootConfig } from '../../lib/boot';
import { FormField } from '../../components/shared/FormField';
import { BATCH_OP_KINDS, verifyBatchReceipt, type BatchOpKind, type BatchOpParams, type BatchOpsRequest, type BatchReceipt } from '../status/batchReceipt';
import { buildSortOrders, moveSortDraftItem, reconcileSortDraft, type SortOrderItem } from '../status/sortSelection';
import { localizedBodyError, localizedError } from './routeErrors';
import { listGroups, listNodes, type BatchMode, type TargetDto } from './routesApi';
// RoutesPage owns selection. Users can sort with numeric input or the up/down controls.
// The shared request adapter handles batch bodies omitted from the generated types.
/** Status-namespace label keys per op (camelCase locale keys); suspend/resume use routes-namespace keys. */
export const BATCH_OP_STATUS_LABEL_KEYS = {
  replace_target: 'batch.op.replaceTarget',
  switch_ingress: 'batch.op.switchIngress',
  switch_egress: 'batch.op.switchEgress',
  set_tags: 'batch.op.setTags',
  set_sort_order: 'batch.op.setSortOrder',
  set_rate_limit: 'batch.op.setRateLimit',
} as const;
export type { BatchOpKind, BatchOpParams, BatchOpsRequest, BatchOpItemResult, BatchOpsResponse } from '../status/batchReceipt';
export interface PortTableRow { route_id: string; remark: string; external_ref?: string | null; protocol: string; host: string; port_start: number; port_end: number }
export interface BatchBarProps {
  workspaceId?: string;
  selectedIds: readonly string[];
  labels?: Readonly<Record<string, string>>;
  onClearSelection: () => void;
  onApplied?: () => void;
  groupsQueryFn?: () => ReturnType<typeof listGroups>;
}
/** Comma/whitespace split, trim, dedupe (replace semantics; empty clears). */
export function parseTagInput(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\s,]+/)) {
    if (part && !seen.has(part)) { seen.add(part); out.push(part); }
  }
  return out;
}
export type RateLimitFieldState = { mode: 'unchanged' } | { mode: 'set'; value: number } | { mode: 'clear' };
/** Double-Option rule: unchanged omitted, clear = null, set = value; null if both unchanged. */
export function buildRateLimitParams(up: RateLimitFieldState, down: RateLimitFieldState) {
  const params: { bandwidth_up_bps?: number | null; bandwidth_down_bps?: number | null } = {};
  if (up.mode === 'set') params.bandwidth_up_bps = up.value;
  if (up.mode === 'clear') params.bandwidth_up_bps = null;
  if (down.mode === 'set') params.bandwidth_down_bps = down.value;
  if (down.mode === 'clear') params.bandwidth_down_bps = null;
  return params.bandwidth_up_bps === undefined && params.bandwidth_down_bps === undefined ? null : params;
}
export { buildSortOrders };
/** A batch confirmation is valid only for the same nonempty set of route IDs. */
export function matchesBatchSelection(openedIds: readonly string[] | null, selectedIds: readonly string[]): boolean {
  if (!openedIds?.length || openedIds.length !== selectedIds.length) return false;
  const remaining = new Set(selectedIds);
  return openedIds.every((id) => remaining.delete(id));
}
function csvEscape(field: string): string {
  const trimmed = field.replace(/^[ \t]+/, '');
  const value = /^[=+\-@|%\t\r]/.test(trimmed) ? `'${field}` : field;
  return value.includes(',') || value.includes('"') || value.includes('\n') || value.includes('\r') ? `"${value.replaceAll('"', '""')}"` : value;
}
/** RFC 4180 CSV with the same columns as the server export. */
export function portTableCsv(rows: readonly PortTableRow[]): string {
  return ['route_id,remark,protocol,host,port_start,port_end', ...rows.map((r) => [r.route_id, r.remark, r.protocol, r.host, String(r.port_start), String(r.port_end)].map(csvEscape).join(','))].join('\n') + '\n';
}
/** Deduped host:port lines from GeoDNS-preferred server rows. */
export function copyAddressesText(rows: readonly PortTableRow[]): string {
  const seen = new Set<string>();
  const lines: string[] = [];
  for (const r of rows) {
    const ports = r.port_end === r.port_start ? String(r.port_start) : r.port_start + '-' + r.port_end;
    const line = r.host.includes(':') && !r.host.startsWith('[') ? `[${r.host}]:${ports}` : `${r.host}:${ports}`;
    if (!seen.has(line)) { seen.add(line); lines.push(line); }
  }
  return lines.join('\n');
}
function fetchPortTableJson(workspaceId?: string): Promise<{ rows: PortTableRow[]; total: number }> {
  return apiRequest('GET', '/api/v1/routes/export-port-table', { params: { query: { fmt: 'json', workspace_id: workspaceId } } });
}
async function fetchPortTableCsvText(workspaceId?: string): Promise<string> {
  const { secretBasePath, apiBasePath } = getBootConfig();
  const apiPrefix = apiBasePath === '/' ? '' : apiBasePath;
  const params = new URLSearchParams({ fmt: 'csv' });
  if (workspaceId) params.set('workspace_id', workspaceId);
  const response = await fetch(`${secretBasePath}${apiPrefix}/routes/export-port-table?${params}`, { credentials: 'include' });
  if (!response.ok) throw new Error(`export csv ${response.status}`);
  return response.text();
}
export async function copyText(text: string): Promise<void> {
  if (!text) throw new Error('nothing to copy');
  try { await navigator.clipboard.writeText(text); return; } catch { /* fall through to the textarea fallback */ }
  if (typeof document === 'undefined') throw new Error('clipboard unavailable');
  const area = document.createElement('textarea');
  area.value = text;
  document.body.appendChild(area);
  try {
    area.select();
    if (!document.execCommand('copy')) throw new Error('clipboard copy failed');
  } finally { area.remove(); }
}
function downloadText(filename: string, text: string, mime: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const anchor = document.createElement('a');
  anchor.href = url; anchor.download = filename; anchor.click(); URL.revokeObjectURL(url);
}
const inputClass = 'rv-field';
const smallButtonClass = 'rv-btn text-xs';
const primaryButtonClass = 'rv-btn rv-primary';
interface FormState {
  host: string; portStr: string; allowLan: boolean; groupId: string; pinnedNodeId: string;
  egressNodeId: string; tagsText: string;
  upMode: RateLimitFieldState['mode']; upVal: string; downMode: RateLimitFieldState['mode']; downVal: string;
}
const emptyForm = (): FormState => ({ host: '', portStr: '', allowLan: false, groupId: '', pinnedNodeId: '', egressNodeId: '', tagsText: '', upMode: 'unchanged', upVal: '', downMode: 'unchanged', downVal: '' });
export function BatchBar({ workspaceId, selectedIds, labels, onClearSelection, onApplied, groupsQueryFn }: BatchBarProps) {
  const { t } = useTranslation('status');
  const { t: tRoutes } = useTranslation('routes');
  const { t: tCommon } = useTranslation('common');
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<BatchMode>('best_effort');
  const [dialog, setDialog] = useState<BatchOpKind | null>(null);
  const [batchIds, setBatchIds] = useState<readonly string[] | null>([]);
  const [stage, setStage] = useState<'form' | 'confirm'>('form');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [results, setResults] = useState<BatchReceipt | null>(null);
  const [copied, setCopied] = useState(false);
  const [f, setF] = useState<FormState>(emptyForm());
  const [sortItems, setSortItems] = useState<readonly SortOrderItem[] | null>([]);
  const patch = (p: Partial<FormState>) => setF((prev) => ({ ...prev, ...p }));
  const groupsQuery = useQuery({ queryKey: ['node-groups'], queryFn: groupsQueryFn ?? (() => listGroups()), enabled: dialog !== null });
  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: () => listNodes(), enabled: dialog !== null });
  const groups = useMemo(() => groupsQuery.data?.items ?? [], [groupsQuery.data]);
  const nodes = useMemo(() => nodesQuery.data?.items ?? [], [nodesQuery.data]);
  const closeDialog = () => { setDialog(null); setStage('form'); };
  const panel = usePanel(closeDialog);
  const invalidateSortDraft = () => { setSortItems(null); closeDialog(); };
  // Leave submitted requests alone; otherwise close stale drafts before the empty-selection return.
  if (!busy && dialog === 'set_sort_order' && !reconcileSortDraft(sortItems, selectedIds)) invalidateSortDraft();
  const invalidateBatchDraft = () => { setBatchIds(null); closeDialog(); };
  if (dialog && dialog !== 'set_sort_order' && !matchesBatchSelection(batchIds, selectedIds)) {
    // Record a change during a request without closing its UI or interrupting the request.
    if (!busy) invalidateBatchDraft();
    else if (batchIds !== null) setBatchIds(null);
  }
  const batchNotice = !busy && batchIds === null
    ? <p role="alert" className="text-sm text-warning">{t('batch.selectionChanged')}</p> : null;
  const sortNotice = sortItems === null
    ? <p role="alert" className="text-sm text-warning">{t('batch.sortSelectionChanged')}</p> : null;
  const opLabel = (op: BatchOpKind) => op === 'suspend' ? tRoutes('actions.batchPause') : op === 'resume' ? tRoutes('actions.batchResume') : t(BATCH_OP_STATUS_LABEL_KEYS[op]);
  const resultsPanel = results ? (
    <section aria-label={t('batch.resultsTitle')} className="space-y-1">
      <h3 className="text-sm font-medium">{t('batch.resultsTitle')}</h3>
      {results.kind === 'unknown'
        ? <p role="alert" className="text-xs text-warning">{t('batch.receiptUnknown')}</p>
        : <p role="status" className="text-xs text-muted-foreground">{t('batch.receiptSummary', {
          op: opLabel(results.op), mode: tRoutes(`batch.${results.mode}`), succeeded: results.succeeded, failed: results.failed,
        })}</p>}
      {results.kind === 'verified' ? <ul className="space-y-1 text-sm">
        {results.results.map((r) => (
          <li key={r.index} className="rounded border border-border px-2 py-1.5">
            <span className="font-medium">{labels?.[r.route_id] ?? r.route_id}</span>{' · '}
            {r.ok ? t('batch.itemOk') : r.error ? localizedBodyError(r.error, (k, o) => tRoutes(k, o)) : t('batch.itemFailed')}
          </li>
        ))}
      </ul> : null}
    </section>
  ) : null;
  if (selectedIds.length === 0) {
    if (!results && !sortNotice && !batchNotice) return null;
    return (
      <section aria-label={t(results ? 'batch.resultsTitle' : 'batch.title')} className="rv-card rt-batch space-y-3 rv-enter">
        {sortNotice}
        {batchNotice}
        {resultsPanel}
        {results ? <button type="button" className={smallButtonClass} onClick={() => setResults(null)}>{t('batch.dismissResults')}</button> : null}
      </section>
    );
  }
  const modeHint = tRoutes(mode === 'atomic' ? 'batch.atomicHint' : 'batch.bestEffortHint');
  const openDialog = (op: BatchOpKind) => {
    setDialog(op);
    setBatchIds(op === 'set_sort_order' ? [] : [...selectedIds]);
    setStage(op === 'suspend' || op === 'resume' ? 'confirm' : 'form');
    setFormError(null); setError(null);
    if (op === 'set_sort_order') setSortItems(selectedIds.map((route_id, i) => ({ route_id, sort_order: i })));
  };
  const rateField = (fieldMode: RateLimitFieldState['mode'], text: string): RateLimitFieldState | 'invalid' => {
    if (fieldMode === 'unchanged') return { mode: 'unchanged' };
    if (fieldMode === 'clear') return { mode: 'clear' };
    const value = parseUint(text);
    return value === null ? 'invalid' : { mode: 'set', value };
  };
  const buildParams = (draft: readonly SortOrderItem[] | null): BatchOpParams | null => {
    if (!dialog) return null;
    switch (dialog) {
      case 'replace_target': {
        const port = Number(f.portStr);
        if (!f.host.trim()) { setFormError(t('batch.validation.hostRequired')); return null; }
        if (!Number.isInteger(port) || port < 1 || port > 65535) { setFormError(t('batch.validation.portInvalid')); return null; }
        const target: TargetDto = { host: f.host.trim(), port, weight: 1, dns_policy: null, allow_private_lan: f.allowLan };
        return { targets: [target] };
      }
      case 'switch_ingress':
        if (!f.groupId && !f.pinnedNodeId) { setFormError(t('batch.validation.groupRequired')); return null; }
        return { ...(f.groupId ? { ingress_group_id: f.groupId } : {}), ...(f.pinnedNodeId ? { pinned_ingress_node_id: f.pinnedNodeId } : {}) };
      case 'switch_egress':
        if (!f.egressNodeId) { setFormError(t('batch.validation.nodeRequired')); return null; }
        return { egress_node_id: f.egressNodeId };
      case 'set_tags': return { tags: parseTagInput(f.tagsText) };
      case 'set_rate_limit': {
        const up = rateField(f.upMode, f.upVal); const down = rateField(f.downMode, f.downVal);
        if (up === 'invalid' || down === 'invalid') { setFormError(t('batch.validation.rateInvalid')); return null; }
        const params = buildRateLimitParams(up, down);
        if (!params) { setFormError(t('batch.validation.rateEmpty')); return null; }
        return params;
      }
      case 'set_sort_order': {
        const orders = draft && buildSortOrders(draft);
        if (!orders) { setFormError(t('batch.validation.sortInvalid')); return null; }
        return { sort_orders: orders };
      }
      default: return {};
    }
  };
  const apply = async () => {
    if (!dialog) return;
    if (dialog !== 'set_sort_order' && !matchesBatchSelection(batchIds, selectedIds)) { invalidateBatchDraft(); return; }
    const draft = dialog === 'set_sort_order' ? reconcileSortDraft(sortItems, selectedIds) : null;
    if (dialog === 'set_sort_order' && !draft) { invalidateSortDraft(); return; }
    const params = buildParams(draft);
    if (!params) { setStage('form'); return; }
    setBusy(true); setError(null); setResults(null);
    try {
      const routeIds = draft ? draft.map((i) => i.route_id) : [...selectedIds];
      const body = { mode, op: dialog, route_ids: routeIds, params } satisfies BatchOpsRequest;
      const response = await apiRequest('POST', '/api/v1/routes/batch-ops', { body });
      const receipt = verifyBatchReceipt(response, body);
      setResults(receipt);
      void queryClient.invalidateQueries({ queryKey: ['routes'] });
      panel.finish(() => {
        if (receipt.kind === 'verified') {
          onApplied?.();
          if (receipt.failed === 0) onClearSelection();
        }
        if (body.op !== 'set_sort_order') setBatchIds([]);
        closeDialog();
      });
    } catch (e) {
      setError(localizedError(e, (k, o) => tRoutes(k, o)));
    } finally { setBusy(false); }
  };
  const runExport = async (kind: 'copy' | 'json' | 'csv') => {
    setError(null); setCopied(false);
    try {
      if (kind === 'csv') { downloadText('port-table.csv', await fetchPortTableCsvText(workspaceId), 'text/csv;charset=utf-8'); return; }
      const { rows, total } = await fetchPortTableJson(workspaceId);
      if (kind === 'json') downloadText('port-table.json', JSON.stringify({ rows, total }, null, 2), 'application/json');
      else if (rows.length === 0) setError(t('batch.noAddressesToCopy'));
      else { await copyText(copyAddressesText(rows)); setCopied(true); }
    } catch (e) { setError(localizedError(e, (k, o) => tRoutes(k, o))); }
  };
  const moveSort = (index: number, dir: -1 | 1) => setSortItems((items) => moveSortDraftItem(items, index, dir));
  const selectField = (id: string, label: string, value: string, onChange: (v: string) => void, options: { id: string; name: string }[]) => (
    <FormField id={id} label={label}>
      <select id={id} className={inputClass} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="" />
        {options.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
      </select>
    </FormField>
  );
  const rateControls = (id: string, label: string, fieldMode: RateLimitFieldState['mode'], setFieldMode: (m: RateLimitFieldState['mode']) => void, value: string, setValue: (v: string) => void) => (
    <div className="space-y-1.5">
      <FormField id={`${id}-mode`} label={label}>
        <select id={`${id}-mode`} className={inputClass} value={fieldMode} onChange={(e) => setFieldMode(e.target.value as RateLimitFieldState['mode'])}>
          <option value="unchanged">{t('batch.fields.unchanged')}</option>
          <option value="set">{t('batch.fields.setValue')}</option>
          <option value="clear">{t('batch.fields.clearValue')}</option>
        </select>
      </FormField>
      {fieldMode === 'set' ? <input className={inputClass} inputMode="numeric" aria-label={label} value={value} onChange={(e) => setValue(e.target.value)} /> : null}
    </div>
  );
  const textField = (id: string, label: string, value: string, onChange: (v: string) => void) => (
    <FormField id={id} label={label}><input id={id} className={inputClass} value={value} onChange={(e) => onChange(e.target.value)} /></FormField>
  );
  const dialogBody = (): ReactNode => {
    if (dialog === 'replace_target') return (
      <div className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          {textField('batch-host', t('batch.fields.host'), f.host, (v) => patch({ host: v }))}
          <FormField id="batch-port" label={t('batch.fields.port')}><input id="batch-port" className={inputClass} inputMode="numeric" value={f.portStr} onChange={(e) => patch({ portStr: e.target.value })} /></FormField>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={f.allowLan} onChange={(e) => patch({ allowLan: e.target.checked })} className="accent-primary" />
          {t('batch.fields.allowPrivateLan')}
        </label>
        {f.allowLan ? <p className="text-xs text-warning">{t('batch.fields.privateLanWarning')}</p> : null}
      </div>
    );
    if (dialog === 'switch_ingress') return (
      <div className="space-y-3">
        {selectField('batch-group', t('batch.fields.ingressGroup'), f.groupId, (v) => patch({ groupId: v }), groups)}
        {selectField('batch-pinned', t('batch.fields.pinnedNode'), f.pinnedNodeId, (v) => patch({ pinnedNodeId: v }), nodes)}
      </div>
    );
    if (dialog === 'switch_egress') return selectField('batch-egress', t('batch.fields.egressNode'), f.egressNodeId, (v) => patch({ egressNodeId: v }), nodes);
    if (dialog === 'set_tags') return textField('batch-tags', t('batch.fields.tags'), f.tagsText, (v) => patch({ tagsText: v }));
    if (dialog === 'set_rate_limit') return (
      <div className="grid gap-3 sm:grid-cols-2">
        <p className="text-sm text-muted-foreground sm:col-span-2">{tRoutes('fields.bandwidthHint')} {tRoutes('fields.rateReconnect')}</p>
        {rateControls('batch-up', t('batch.fields.bandwidthUp'), f.upMode, (m) => patch({ upMode: m }), f.upVal, (v) => patch({ upVal: v }))}
        {rateControls('batch-down', t('batch.fields.bandwidthDown'), f.downMode, (m) => patch({ downMode: m }), f.downVal, (v) => patch({ downVal: v }))}
      </div>
    );
    if (dialog === 'set_sort_order') return (
      <div className="space-y-2">
        <p className="text-xs text-muted-foreground">{t('batch.fields.dragHint')}</p>
        <ul className="space-y-1.5">
          {sortItems?.map((row, index) => (
            <li key={row.route_id} className="flex items-center gap-2 rounded border border-border px-2 py-1.5">
              <span className="min-w-0 flex-1 truncate text-sm">{labels?.[row.route_id] ?? row.route_id}</span>
              <input className="rv-field w-20" inputMode="numeric" aria-label={t('batch.fields.sortOrder')} value={String(row.sort_order)} onChange={(e) => setSortItems((items) => items && items.map((i, j) => (j === index ? { ...i, sort_order: Number(e.target.value) } : i)))} />
              <button type="button" className={smallButtonClass} aria-label={t('batch.fields.moveUp')} onClick={() => moveSort(index, -1)}>↑</button>
              <button type="button" className={smallButtonClass} aria-label={t('batch.fields.moveDown')} onClick={() => moveSort(index, 1)}>↓</button>
            </li>
          ))}
        </ul>
      </div>
    );
    return null;
  };
  const summary = dialog ? t('batch.confirmSummary', { op: opLabel(dialog), count: selectedIds.length, mode: tRoutes(`batch.${mode}`) }) : '';
  return (
    <section aria-label={t('batch.title')} className="rv-card rt-batch space-y-3 rv-enter">
      <div className="flex flex-wrap items-center gap-2">
        <span className="rv-badge text-primary">{t('batch.selectedCount', { count: selectedIds.length })}</span>
        <button type="button" className={smallButtonClass} onClick={onClearSelection}>{t('batch.clearSelection')}</button>
        <fieldset className="flex items-center gap-2">
          <legend className="float-left mr-1 text-xs text-muted-foreground">{t('batch.modeLabel')}</legend>
          {(['atomic', 'best_effort'] as BatchMode[]).map((m) => (
            <label key={m} className="flex items-center gap-1 text-sm">
              <input type="radio" name="batchbar-mode" checked={mode === m} onChange={() => setMode(m)} className="accent-primary" />
              {tRoutes(`batch.${m}`)}
            </label>
          ))}
        </fieldset>
      </div>
      <p className="text-xs text-muted-foreground">{modeHint}</p>
      <div className="flex flex-wrap gap-1.5">
        {BATCH_OP_KINDS.map((op) => <button key={op} type="button" className={smallButtonClass} onClick={() => openDialog(op)}>{opLabel(op)}</button>)}
      </div>
      <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
        <span className="text-xs text-muted-foreground">{tRoutes('batch.exports')}</span>
        <button type="button" className={smallButtonClass} onClick={() => void runExport('copy')}>{t('batch.op.copyAddresses')}</button>
        <button type="button" className={smallButtonClass} onClick={() => void runExport('json')}>{t('batch.op.exportJson')}</button>
        <button type="button" className={smallButtonClass} onClick={() => void runExport('csv')}>{t('batch.op.exportCsv')}</button>
      </div>
      {copied ? <p className="text-xs text-accent" role="status">{t('batch.copied')}</p> : null}
      {sortNotice}
      {batchNotice}
      {error && !dialog ? <p role="alert" className="text-sm text-danger">{error}</p> : null}
      {resultsPanel}
      {dialog && (
        <Panel panel={panel} className="rt-modal" title={opLabel(dialog)} icon={Layers} busy={busy}>
          <div className="rv-panel-body rt-modal-body">
            {dialog === 'replace_target' && <p className="text-sm text-warning">{tRoutes('targets.replaceAll')}</p>}
            {stage === 'form' ? dialogBody() : (
              <>
                <p className="text-sm">{summary}</p>
                <p className="text-xs text-muted-foreground">{modeHint}</p>
              </>
            )}
            {stage === 'form' && formError && <p role="alert" className="text-sm text-danger">{formError}</p>}
            {stage === 'confirm' && error && <p role="alert" className="rt-error">{error}</p>}
          </div>
          <footer className="rv-panel-foot">
            {stage === 'form' || dialog === 'suspend' || dialog === 'resume' ? (
              <button type="button" className="rv-btn" disabled={busy} onClick={panel.close}>{tCommon('actions.cancel')}</button>
            ) : (
              <button type="button" className="rv-btn" disabled={busy} onClick={() => setStage('form')}>{tRoutes('wizard.back')}</button>
            )}
            {stage === 'form' ? (
              <button type="button" className={primaryButtonClass} onClick={() => { setFormError(null); if (buildParams(sortItems)) setStage('confirm'); }}>{tRoutes('batch.review')}</button>
            ) : (
              <button type="button" className={primaryButtonClass} disabled={busy} onClick={() => void apply()}>{opLabel(dialog)}</button>
            )}
          </footer>
        </Panel>
      )}
    </section>
  );
}
