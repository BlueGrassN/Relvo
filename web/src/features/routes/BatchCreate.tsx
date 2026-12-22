import { isIngress, NoIngress } from './IngressChoice';
import { CirclePlus, Trash2, Layers, ClipboardPaste } from 'lucide-react';
import { Panel, usePanel } from '../../components/shared/Panel';
import './rule-dialog.css';
import './bulk/bulk.css';
import { isApiClientError } from '../../api/client';
import { BatchReceipt } from './bulk/BatchReceipt';
import { prepareRows, receiptFor, type Receipt } from './bulk/model';
import { PathPicker, pathIssue, type PathInventory, type PathSelection } from './paths';
import { DirectEntry } from './paths/DirectEntry';
import { RateSelector, formatRate } from './limits';
import { useLayoutEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from './RuleField';
import { buildCreatePayload, emptyRouteForm, parseUint, targetPortIssue, type RouteFormState } from './routeForm';
import { localizedError } from './routeErrors';
import { inputClass, smallButtonClass } from './RouteEditors';
import { batchCreateRoutes, type BatchMode, type NodeGroupResponse } from './routesApi';
import { TargetFields } from './destinations/TargetFields';
import { emptyDraft, MAX_ROWS, pasteRows, type Draft } from './destinations/batch';
import { destinationHost, destinationPort } from './destinations/parse';

export interface BatchCreateProps {
  workspaceId: string;
  groups: readonly NodeGroupResponse[];
  inventory?: PathInventory;
  onClose: () => void;
  onDone: () => void;
}

// The server allocates each TCP listen port from the shared ingress group.
export function BatchCreate({ groups, inventory, workspaceId, onClose, onDone }: BatchCreateProps) {
  const { t } = useTranslation('routes');
  const { t: bulk } = useTranslation('bulk');
  const { t: limits } = useTranslation('limits');
  const [owner] = useState(inventory?.userId);
  const [form, setForm] = useState<RouteFormState>(() => emptyRouteForm(workspaceId));
  const [selection, setSelection] = useState<PathSelection | null>(null);
  const [direct, setDirect] = useState({ ingress_group_id: '', pinned_ingress_node_id: '' });
  const [attempts, setAttempts] = useState(0);
  const ingress = groups.filter(isIngress);
  const group = ingress.find(candidate => candidate.id === direct.ingress_group_id);
  const exitId = selection ? form.hops.at(-1)?.node_id : undefined;
  const exit = exitId ? inventory?.nodes.find(n => n.id === exitId) : undefined;
  const invalidRate = parseUint(form.default_rate_bps) == null;
  const locked = useRef(false);
  const [mode, setMode] = useState<BatchMode>('best_effort');
  const [drafts, setDrafts] = useState<Draft[]>([emptyDraft(0), emptyDraft(1)]);
  const nextKey = useRef(2);
  const [pasteError, setPasteError] = useState<string | null>(null);
  const ready = drafts.filter(d => destinationHost(d.host) && destinationPort(d.port) && !targetPortIssue(d.port)).length;
  const [result, setResult] = useState<Receipt | null>(null);
  const [uncertain, setUncertain] = useState<{ requestId?: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [draftErrors, setDraftErrors] = useState<string[]>([]);

  const panel = usePanel(onClose);
  const body = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const message = body.current?.querySelector<HTMLElement>('[aria-invalid="true"], [role="alert"], section[role="status"]');
    if (message) {
      for (let fold = message.closest('details'); fold; fold = fold.parentElement?.closest('details') ?? null) fold.open = true;
      message.focus({ preventScroll: true });
      message.scrollIntoView({ block: 'center' });
    }
  }, [attempts, error, result, pasteError, uncertain]);

  if (workspaceId !== form.workspace_id || owner !== inventory?.userId) return (
    <Panel panel={panel} className="rt-modal" title={t('batch.title')} icon={Layers}>
      <div className="rv-panel-body"><p role="alert">{bulk('changed')}</p></div>
    </Panel>
  );

  const patch = (fields: Partial<RouteFormState>) => {
    setForm(previous => ({ ...previous, ...fields }));
    setError(null);
  };

  const selectPath = (next: PathSelection | null, fields: Partial<RouteFormState>) => {
    setSelection(next);
    // Returning to direct forwarding must also release a tunnel's ingress pin.
    patch(next ? fields : { link_mode: 'direct', hops: [], ...direct });
  };

  const selectEntry = (fields: Partial<RouteFormState>) => {
    const next = { ...direct, ...fields };
    setDirect(next);
    patch(next);
  };

  const setDraft = (i: number, patch: Partial<Draft>) => {
    setDrafts(ds => ds.map((d, j) => j === i ? {
      ...d, ...patch, issue: 'remark' in patch ? d.issue : undefined,
    } : d));
    if (draftErrors[i] && !('remark' in patch)) setDraftErrors(errors => errors.map((error, j) => j === i ? '' : error));
  };

  const importRows = (text: string, at?: number) => {
    if (locked.current) return;
    const parsed = pasteRows(text, drafts, nextKey.current, at);
    if ('error' in parsed) {
      setPasteError(parsed.error);
      return;
    }
    nextKey.current += parsed.rows.length;
    setDrafts(parsed.rows);
    if (parsed.rows.some(row => row.issue)) setAttempts(n => n + 1);
    setPasteError(null);
    setError(null);
    setDraftErrors([]);
  };

  const submit = async () => {
    if (locked.current || pasteError) return;
    setError(null);
    setAttempts(n => n + 1);
    const { items, common, rowErrors } = prepareRows(form, drafts, inventory?.transports);
    setDraftErrors(rowErrors);
    if (selection ? !inventory || pathIssue(form, selection, inventory) : !group) return;
    if (!selection && direct.pinned_ingress_node_id && !inventory?.members.some(m =>
      m.group_id === direct.ingress_group_id && m.node_id === direct.pinned_ingress_node_id)) {
      return setError(t('validation.pinNotInGroup'));
    }
    if (invalidRate) return;
    if (common) return setError(t('validation.' + common[1]));
    if (rowErrors.some(Boolean)) return;

    // Latch synchronously, even if a second submit arrives before React re-renders.
    locked.current = true;
    setBusy(true);
    try {
      const response = await batchCreateRoutes({ mode, items: items.map(draft => buildCreatePayload(draft)) });
      const receipt = receiptFor(mode, drafts, response);
      setResult(receipt);
      if (!receipt) setUncertain({});
      if (receipt && !receipt.created) return;
    } catch (e) {
      if (isApiClientError(e) && e.status >= 400 && e.status < 500 && e.code !== 'UNKNOWN_ERROR') {
        setError(localizedError(e, t));
        locked.current = false;
        return;
      }
      // A lost response can follow committed writes. Refresh the list and
      // withhold resubmission until the operator has checked the outcome.
      setUncertain({ requestId: isApiClientError(e) ? e.requestId : undefined });
    } finally {
      setBusy(false);
    }
    onDone();
  };

  const editing = !result && !uncertain;
  const groupError = attempts > 0 && !group ? t('validation.chooseGroup') : undefined;
  return (
    <Panel panel={panel} className="rt-modal" title={t('batch.title')} subtitle={editing ? bulk('shared') : undefined}
      icon={Layers} busy={busy} wide>
      <div className="rv-panel-body rt-modal-body" ref={body}>
        {error && <p tabIndex={-1} role="alert" className="rt-error">{error}</p>}
        {uncertain && <p tabIndex={-1} role="alert" className="rt-error">
          {bulk('uncertain')}{uncertain.requestId && <bdi> ({uncertain.requestId})</bdi>}
        </p>}
        {result && <BatchReceipt receipt={result} drafts={drafts} />}
        {editing && <>
          <fieldset disabled={busy} className="space-y-3">
            <legend className="sr-only">{bulk('settings')}</legend>
            <div className={inventory && !selection ? 'rt-bulk-options' : undefined}>
              {inventory && <PathPicker inventory={inventory} form={form} batch selection={selection} onSelect={selectPath} />}
              {!selection && <DirectEntry inventory={inventory} form={form} patch={selectEntry} id="batch-entry">
              <FormField id="batch-ingress" label={t('fields.ingressGroup')} error={groupError}>
                <select id="batch-ingress" className={inputClass} value={group?.id ?? ''}
                  onChange={event => {
                    const id = event.target.value;
                    const pin = inventory?.members.some(m => m.group_id === id && m.node_id === direct.pinned_ingress_node_id)
                      ? direct.pinned_ingress_node_id : '';
                    selectEntry({ ingress_group_id: id, pinned_ingress_node_id: pin });
                  }}>
                  <option value="">{t('fields.noGroup')}</option>
                  {ingress.map(group => <option value={group.id} key={group.id}>{group.name}</option>)}
                </select>
              </FormField>
              </DirectEntry>}
            </div>
            {!selection && !ingress.length && <NoIngress portal={false} />}
            <div className="rt-bulk-options">
              <RateSelector id="batch-rate" userId={inventory?.userId} workspaceId={workspaceId}
                value={form.default_rate_bps} onChange={value => patch({ default_rate_bps: value })}
                error={attempts > 0 && invalidRate ? limits('invalidSpeed') : undefined} />
              <FormField id="batch-mode" label={t('batch.mode')} hint={t(mode === 'atomic' ? 'batch.atomicHint' : 'batch.bestEffortHint')}>
                <select className={inputClass} id="batch-mode" value={mode} onChange={e => setMode(e.target.value as BatchMode)}>
                  <option value="best_effort">{t('batch.best_effort')}</option>
                  <option value="atomic">{t('batch.atomic')}</option>
                </select>
              </FormField>
            </div>
          </fieldset>
          <fieldset disabled={busy} className="space-y-2">
            <label htmlFor="batch-paste" className="flex items-center gap-2 text-sm font-medium">
              <ClipboardPaste size={17} aria-hidden className="text-primary" />{t('batch.paste')}
            </label>
            <textarea id="batch-paste" className="rv-field resize-none" rows={2} value=""
              autoComplete="off" spellCheck={false} aria-describedby="batch-paste-hint"
              aria-invalid={pasteError ? true : undefined} placeholder={t('batch.pasteExample')}
              onPaste={event => { event.preventDefault(); importRows(event.clipboardData.getData('text/plain')); }}
              onDrop={event => { event.preventDefault(); importRows(event.dataTransfer.getData('text/plain')); }}
              onChange={event => { if (event.target.value.length > 1) importRows(event.target.value); }} />
            <p id="batch-paste-hint" className="text-xs text-muted-foreground">{t('batch.pasteHint', { max: MAX_ROWS })}</p>
            {pasteError && (
              <div className="rt-error flex flex-wrap items-center justify-between gap-2">
                <p tabIndex={-1} role="alert">{t('batch.' + pasteError, { max: MAX_ROWS })}</p>
                <button type="button" className={smallButtonClass} onClick={() => setPasteError(null)}>
                  {t('batch.keep')}
                </button>
              </div>
            )}
          </fieldset>
          <div className="rt-bulk-heading">
            <p aria-live="polite" className="text-sm font-medium">
              {t('batch.preview', { ready, total: drafts.length })}
            </p>
            <div className="flex flex-wrap items-center gap-2 min-w-0 text-xs text-muted-foreground">
              {selection ? <bdi>{selection.path.name}{exit && <> → {exit.name}</>}</bdi> : group && <bdi>{group.name}</bdi>}
              <span className="rv-badge">TCP · {formatRate(form.default_rate_bps, limits('unlimited'))}</span>
            </div>
          </div>
          <div className="rt-bulk-list">
            {drafts.map((d, i) => (
              <fieldset key={d.key} disabled={busy} className="rv-enter">
                <FormField id={`batch-${i}-remark`} label={<><span className="text-muted-foreground">#{i + 1}</span> {t('fields.remark')}</>}>
                  <input id={`batch-${i}-remark`} className={inputClass} value={d.remark} onChange={(e) => setDraft(i, { remark: e.target.value })} />
                </FormField>
                <div className="rt-bulk-destination">
                  <TargetFields id={`batch-${i}`} target={d}
                    hostError={d.issue ? t('batch.lineError', { line: d.line, reason: t('targets.' + d.issue) })
                      : draftErrors[i] === 'host' ? t('validation.host') : undefined}
                    portError={draftErrors[i] && draftErrors[i] !== 'host' ? t('validation.' + draftErrors[i]) : undefined}
                    onChange={patch => setDraft(i, patch)} onPasteRows={text => importRows(text, i)} />
                </div>
                <button type="button" className="rv-icon-btn text-danger" title={t('batch.remove', { n: i + 1 })}
                  aria-label={t('batch.remove', { n: i + 1 })}
                  disabled={drafts.length === 1} onClick={() => {
                    setDrafts((ds) => ds.filter((_, index) => index !== i));
                    setDraftErrors([]);
                  }}><Trash2 aria-hidden /></button>
              </fieldset>
            ))}
          </div>
          <button type="button" disabled={busy || drafts.length >= MAX_ROWS} className={smallButtonClass} onClick={() => {
            const row = emptyDraft(nextKey.current++);
            setDrafts(ds => [...ds, row]);
          }}><CirclePlus aria-hidden />{t('batch.addItem')}</button>
        </>}
      </div>
      <footer className="rv-panel-foot">
        <span className="rv-badge mr-auto">{drafts.length}</span>
        {editing && <button type="button" className="rv-btn" disabled={busy} onClick={panel.close}>{t('wizard.cancel')}</button>}
        {result && result.failed.length > 0 ? (
          <button type="button" className="rv-btn" onClick={() => {
            locked.current = false;
            setDrafts(result.failed);
            setResult(null);
            setDraftErrors([]);
            body.current?.scrollTo(0, 0);
          }}>{t('batch.editFailed')}</button>
        ) : null}
        {!editing ? (
          <button type="button" className="rv-btn rv-primary" onClick={panel.close}>{t('batch.done')}</button>
        ) : (
          <button type="button" disabled={busy || Boolean(pasteError)} className="rv-btn rv-primary" onClick={() => void submit()}>
            {busy ? t('wizard.saving') : t('batch.submit')}
          </button>
        )}
      </footer>
    </Panel>
  );
}
