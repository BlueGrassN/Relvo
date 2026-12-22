import { matchesBatchSelection, parseTagInput, buildRateLimitParams, type RateLimitFieldState } from './batchDraft';
import { parseUint } from './routeValidate';
import { Panel, usePanel } from '../../components/shared/Panel';
import { SortRules } from './SortRules';
import { Layers } from 'lucide-react';
import './rule-dialog.css';
import { useMemo, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { apiRequest } from '../../api/request';
import { usePortExport } from './portExport';
import { entryOptions, isIngress } from './paths/entries';
import { ingressNodes, type PathInventory } from './paths/inventory';
export { portTableCsv, copyAddressesText, type PortTableRow } from './portExport';
export { copyText } from './copyFeedback';
import { FormField } from '../../components/shared/FormField';
import { BATCH_OP_KINDS, verifyBatchReceipt, type BatchOpKind, type BatchOpParams, type BatchOpsRequest, type BatchReceipt } from '../status/batchReceipt';
import { buildSortOrders, reconcileSortDraft, type SortOrderItem } from '../status/sortSelection';
import { localizedBodyError, localizedError } from './routeErrors';
import { listGroups, listNodes, type BatchMode, type TargetDto } from './routesApi';
import { BatchPreview } from './BatchPreview';
import { combineReceipts, needsPreview, reviewBatch, type ReviewedBatch } from '../status/batchPreview';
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
export interface BatchBarProps {
  inventory?: PathInventory;
  workspaceId?: string;
  selectedIds: readonly string[];
  labels?: Readonly<Record<string, string>>;
  onClearSelection: () => void;
  onApplied?: () => void;
  groupsQueryFn?: () => ReturnType<typeof listGroups>;
}
export { buildSortOrders };
export { matchesBatchSelection, parseTagInput, buildRateLimitParams, type RateLimitFieldState } from './batchDraft';
const inputClass = 'rv-field';
const smallButtonClass = 'rv-btn text-xs';
const primaryButtonClass = 'rv-btn rv-primary';
interface FormState {
  host: string; portStr: string; allowLan: boolean; groupId: string; pinnedNodeId: string;
  exitGroup: string; provider: boolean; egressNodeId: string; egressEndpoint: string; tagsText: string;
  upMode: RateLimitFieldState['mode']; upVal: string; downMode: RateLimitFieldState['mode']; downVal: string;
}
const emptyForm = (): FormState => ({ host: '', portStr: '', allowLan: false, groupId: '', pinnedNodeId: '', exitGroup: '', provider: false, egressNodeId: '', egressEndpoint: '', tagsText: '', upMode: 'unchanged', upVal: '', downMode: 'unchanged', downVal: '' });
export function BatchBar({ inventory, workspaceId, selectedIds, labels, onClearSelection, onApplied, groupsQueryFn }: BatchBarProps) {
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
  const [review, setReview] = useState<ReviewedBatch | null>(null);
  const [results, setResults] = useState<BatchReceipt | null>(null);
  const exportPorts = usePortExport(workspaceId);
  const [receiptLabels, setReceiptLabels] = useState(labels);
  const [copied, setCopied] = useState(false);
  const [f, setF] = useState<FormState>(emptyForm());
  const [sortItems, setSortItems] = useState<readonly SortOrderItem[] | null>([]);
  const patch = (p: Partial<FormState>) => setF((prev) => ({ ...prev, ...p }));
  const groupsQuery = useQuery({ queryKey: ['node-groups'], queryFn: groupsQueryFn ?? (() => listGroups()), enabled: !inventory && dialog !== null });
  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: () => listNodes(), enabled: !inventory && dialog !== null });
  const groups = useMemo(() => inventory?.groups ?? groupsQuery.data?.items ?? [], [inventory, groupsQuery.data]);
  const nodes = useMemo(() => inventory?.nodes ?? nodesQuery.data?.items ?? [], [inventory, nodesQuery.data]);
  const BatchExit = inventory?.pathEditor?.hop?.BatchExit;
  const entries = inventory && entryOptions(inventory);
  const ingress = entries?.groups ?? groups.filter(isIngress);
  const pins = inventory && f.groupId ? ingressNodes(inventory, f.groupId) : entries?.nodes ?? nodes;
  const exits = groups.filter(group => group.role === 'egress' || group.role === 'hybrid');
  const memberIds = new Set(inventory?.members.filter(m => m.group_id === f.exitGroup).map(m => m.node_id));
  const exitNodes = f.exitGroup ? nodes.filter(node => memberIds.has(node.id)) : nodes;
  const byGroup = Boolean(BatchExit && f.provider && f.exitGroup);
  const closeDialog = () => { setDialog(null); setReview(null); setStage('form'); };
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
            <span className="font-medium">{receiptLabels?.[r.route_id] ?? r.route_id}</span>{' · '}
            {r.skipped && <span className="text-muted-foreground">{t('batch.preview.skipped')} · </span>}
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
      case 'switch_ingress': {
        if (!f.groupId && !f.pinnedNodeId) { setFormError(t('batch.validation.groupRequired')); return null; }
        const group = f.groupId || entries?.entry(f.pinnedNodeId).group;
        if ((inventory && !group) || (group && !ingress.some(g => g.id === group))) {
          setFormError(t('batch.validation.groupRequired')); return null;
        }
        if (f.pinnedNodeId && !pins.some(node => node.id === f.pinnedNodeId)) {
          setFormError(t('batch.validation.pinRequired')); return null;
        }
        return { ...(group && { ingress_group_id: group }), ...(f.pinnedNodeId && { pinned_ingress_node_id: f.pinnedNodeId }) };
      }
      case 'switch_egress':
        if (f.exitGroup && !exits.some(group => group.id === f.exitGroup)) {
          setFormError(tRoutes('errors.EGRESS_MEMBERSHIP')); return null;
        }
        if (byGroup) return { egress_group_id: f.exitGroup };
        if (!f.egressNodeId || !exitNodes.some(node => node.id === f.egressNodeId)) { setFormError(t('batch.validation.nodeRequired')); return null; }
        return {
          egress_node_id: f.egressNodeId,
          ...(f.exitGroup && { egress_group_id: f.exitGroup }),
          ...(f.egressEndpoint.trim() && { egress_endpoint: f.egressEndpoint.trim() }),
        };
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
  const preview = async () => {
    if (!dialog || busy) return;
    setFormError(null);
    const params = buildParams(sortItems);
    if (!params) return;
    if (!needsPreview(dialog)) { setStage('confirm'); return; }
    const body = { op: dialog, mode, route_ids: [...selectedIds], params };
    setBusy(true); setReview(null);
    try {
      const data = await apiRequest('POST', '/api/v1/routes/batch-ops/preview', { body });
      const checked = reviewBatch(data, body);
      if (!checked) { setFormError(t('batch.preview.unverified')); return; }
      setReview(checked);
      setStage('confirm');
    } catch (e) {
      setFormError(localizedError(e, (k, o) => tRoutes(k, o)));
    } finally { setBusy(false); }
  };
  const apply = async () => {
    if (!dialog || busy || (needsPreview(dialog) && !review?.allowed)) return;
    if (dialog !== 'set_sort_order' && !matchesBatchSelection(batchIds, selectedIds)) { invalidateBatchDraft(); return; }
    const draft = dialog === 'set_sort_order' ? reconcileSortDraft(sortItems, selectedIds) : null;
    if (dialog === 'set_sort_order' && !draft) { invalidateSortDraft(); return; }
    const params = buildParams(draft);
    if (!params) { setStage('form'); return; }
    setBusy(true); setError(null); setResults(null);
    try {
      const routeIds = draft ? draft.map((i) => i.route_id) : [...selectedIds];
      const body = review?.request ?? { mode, op: dialog, route_ids: routeIds, params } satisfies BatchOpsRequest;
      const response = await apiRequest('POST', '/api/v1/routes/batch-ops', { body });
      const receipt = combineReceipts(verifyBatchReceipt(response, body), review);
      setReceiptLabels(labels);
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
      const outcome = await exportPorts(kind);
      if (outcome === 'empty') setError(t('batch.noAddressesToCopy'));
      if (outcome === 'copied') setCopied(true);
    } catch (e) { setError(localizedError(e, (k, o) => tRoutes(k, o))); }
  };
  const selectField = (id: string, label: string, value: string, onChange: (v: string) => void, options: readonly { id: string; name: string }[]) => (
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
        {selectField('batch-group', t('batch.fields.ingressGroup'), f.groupId, groupId => patch({ groupId, pinnedNodeId: '' }), ingress)}
        {selectField('batch-pinned', t('batch.fields.pinnedNode'), f.pinnedNodeId, pinnedNodeId => patch({ pinnedNodeId }), pins)}
      </div>
    );
    if (dialog === 'switch_egress') return (
      <div className="space-y-3">
        {inventory && selectField('batch-egress-group', t('batch.fields.egressGroup'), f.exitGroup,
          exitGroup => patch({ exitGroup, provider: false, egressNodeId: '', egressEndpoint: '' }), exits)}
        {BatchExit && f.exitGroup && <BatchExit active={f.provider}
          onChange={provider => patch({ provider, egressNodeId: '', egressEndpoint: '' })} />}
        {!byGroup && <>
          {selectField('batch-egress', t('batch.fields.egressNode'), f.egressNodeId, (v) => patch({ egressNodeId: v, egressEndpoint: '' }), exitNodes)}
          <FormField id="batch-egress-endpoint" label={t('batch.fields.egressEndpoint')} hint={t('batch.fields.egressHint')}>
            <input id="batch-egress-endpoint" className={inputClass} value={f.egressEndpoint} maxLength={512}
              placeholder="edge.example.com:8443/path" autoComplete="off"
              onChange={event => patch({ egressEndpoint: event.target.value })} />
          </FormField>
          {f.exitGroup && !exitNodes.length && <p role="status" className="text-sm text-muted-foreground">
            {t('batch.fields.noMembers')}
          </p>}
        </>}
      </div>
    );
    if (dialog === 'set_tags') return textField('batch-tags', t('batch.fields.tags'), f.tagsText, (v) => patch({ tagsText: v }));
    if (dialog === 'set_rate_limit') return (
      <div className="grid gap-3 sm:grid-cols-2">
        <p className="text-sm text-muted-foreground sm:col-span-2">{tRoutes('fields.bandwidthHint')} {tRoutes('fields.rateReconnect')}</p>
        {rateControls('batch-up', t('batch.fields.bandwidthUp'), f.upMode, (m) => patch({ upMode: m }), f.upVal, (v) => patch({ upVal: v }))}
        {rateControls('batch-down', t('batch.fields.bandwidthDown'), f.downMode, (m) => patch({ downMode: m }), f.downVal, (v) => patch({ downVal: v }))}
      </div>
    );
    if (dialog === 'set_sort_order') return <SortRules rows={sortItems ?? []} labels={labels} onChange={setSortItems} />;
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
        {BATCH_OP_KINDS.map((op) => <button key={op} data-batch-op={op} type="button" className={smallButtonClass} onClick={() => openDialog(op)}>{opLabel(op)}</button>)}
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
                {!review && <ol data-batch-selection className="space-y-1 text-sm break-all">
                  {(dialog === 'set_sort_order' ? sortItems?.map(row => row.route_id) : selectedIds)?.map(id =>
                    <li key={id}>{labels?.[id] ?? id}</li>)}
                </ol>}
                {review && <BatchPreview preview={review} labels={labels}
                  names={new Map([...groups, ...nodes].map(v => [v.id, v.name]))} />}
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
              <button type="button" className="rv-btn" disabled={busy} onClick={() => { setReview(null); setError(null); setStage('form'); }}>{tRoutes('wizard.back')}</button>
            )}
            {stage === 'form' ? (
              <button type="button" className={primaryButtonClass} disabled={busy} onClick={() => void preview()}>{tRoutes('batch.review')}</button>
            ) : (
              <button type="button" className={primaryButtonClass} disabled={busy || (needsPreview(dialog) && !review?.allowed)} onClick={() => void apply()}>{opLabel(dialog)}</button>
            )}
          </footer>
        </Panel>
      )}
    </section>
  );
}
