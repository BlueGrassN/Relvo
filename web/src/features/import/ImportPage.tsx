import { ArrowLeft, Download, FileInput, ListChecks, ReceiptText } from 'lucide-react';
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useInRouterContext } from 'react-router';
import { canOpenPage } from '../../app/pageAccess';
import { useShellContext } from '@/app/shellContext';
import { useSession } from '@/features/auth/useSession';
import {
  commitImport,
  listIngressGroups,
  localizedImportError,
  previewImport,
  type IngressGroupQuery,
} from './api';
import {
  FORMAT_REGISTRY_MIRROR,
  MAX_IMPORT_BYTES,
  acceptedExtensions,
  formatBytes,
  formatLabelKey,
  isDirectTemplate,
  uncheckedPlacement,
} from './importLogic';
import { ImportContextPanel, type IngressGroups } from './ImportContextPanel';
import { ImportFilePicker } from './ImportFilePicker';
import { ImportPreviewTable } from './ImportPreviewTable';
import { ImportSample, ImportTemplateGuide } from './ImportTemplates';
import { ImportCommit } from './ImportCommit';
import { downloadCsv, receiptCsv } from './importResults';
import {
  createImportPreviewController,
  currentPreview,
  previewDisplayRows,
  previewForCommit,
  type ImportPreviewController,
} from './importPreviewController';
import type { BatchMode, NodeGroupResponse } from '../routes/routesApi';

import './import.css';

const primaryButtonClass = 'rv-btn rv-primary';
const smallButtonClass = 'rv-btn';

function supportsIngress(group: NodeGroupResponse): boolean {
  return group?.role === 'ingress' || group?.role === 'hybrid';
}

/** Claim the read at click time, before an older response can invalidate the preview. */
export function createImportIngressSearch(
  controller: ImportPreviewController,
  publish: (groups: IngressGroups) => void,
) {
  let latest = 0;
  const load = async (query?: IngressGroupQuery) => {
    const request = ++latest;
    publish({ status: 'loading' });
    // Let an immediate effect cleanup (including StrictMode replay) cancel the initial GET.
    if (!query) await Promise.resolve();
    if (request !== latest) return;
    const q = query?.q.trim() ?? '';
    try {
      const { items, page, per_page, total } = await listIngressGroups(query && { q, page: query.page });
      if (request !== latest) return;
      const eligible = items.filter(supportsIngress);
      const selectedId = controller.getSnapshot().inputs.ingressGroupId;
      // An ID absent from this page is not evidence that it is no longer eligible.
      if (selectedId && items.some((group) => group?.id === selectedId && !supportsIngress(group))) {
        controller.updatePlacement({ ingressGroupId: '' });
      }
      if (request === latest) {
        publish({ status: 'ready', q, page, hasNext: page * per_page < total, items: eligible });
      }
    } catch {
      if (request === latest) publish({ status: 'unavailable' });
    }
  };
  return { load, cancel: () => { latest += 1; } };
}

/**
 * Competitor config import: format registry (mirrored from Rust
 * `FORMAT_REGISTRY`) → file (picker + drag-drop, 1 MiB client mirror
 * cap, checked before any read) → context → server dry-run preview →
 * commit via the landed batch endpoint.
 *
 * Route parsing is server-side. The local content sniff supplies a display
 * label only. Preview results belong to the selected file, format and
 * placement inputs; source file bytes are never rendered.
 */
export function ImportPage({ controller: suppliedController }: { controller?: ImportPreviewController } = {}) {
  const [controller] = useState(() => suppliedController ?? createImportPreviewController({ previewImport, commitImport }));
  const state = useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
  const { format, file, workspaceId, ingressGroupId, pinnedNodeId, defaultProtocol, allowPrivateLan } = state.inputs;
  const { mode, committing, detected, fileProblem, pendingSubmission, latestReceipt } = state;
  const receipts = [pendingSubmission && { submission: pendingSubmission, status: 'pending' as const }, latestReceipt]
    .filter((receipt) => receipt !== null);
  const previewing = state.preview.status === 'pending';
  const outcome = currentPreview(state);
  const displayRows = useMemo(() => outcome ? previewDisplayRows(outcome, format) : [], [outcome, format]);
  const submitted = latestReceipt?.submission.generation === state.generation;
  const unchecked = useMemo(() => displayRows.filter(uncheckedPlacement).length, [displayRows]);
  const canCommit = !submitted && previewForCommit(state) !== null;
  const issues = state.preview.status === 'ready' ? state.preview.batchIssues : [];
  const commitScopeHintId = useId();
  const { t } = useTranslation('import');
  const { me } = useSession();
  const routed = useInRouterContext();
  const { registerPaletteCommand } = useShellContext();

  useEffect(
    () =>
      registerPaletteCommand({
        id: 'import.open',
        labelKey: 'palette.open',
        labelNs: 'import',
        path: '/import',
      }),
    [registerPaletteCommand],
  );

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const previewRef = useRef<HTMLDivElement>(null);
  const receiptRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (outcome) {
      previewRef.current?.focus({ preventScroll: true });
      previewRef.current?.scrollIntoView({ block: 'start' });
    }
  }, [outcome]);

  useEffect(() => {
    if (latestReceipt) receiptRef.current?.focus();
  }, [latestReceipt]);

  // `me` loads async (react-query); the same placement update path handles prefill and user changes.
  const tenantId = me?.tenant_id ?? '';
  useEffect(() => { controller.prefillWorkspace(tenantId); }, [controller, tenantId]);
  const [groups, setGroups] = useState<IngressGroups>({ status: 'loading' });
  const [groupSearch] = useState(() => createImportIngressSearch(controller, setGroups));
  useLayoutEffect(() => {
    void groupSearch.load();
    return groupSearch.cancel;
  }, [groupSearch]);

  const selectedInfo = FORMAT_REGISTRY_MIRROR.find((f) => f.id === format);
  const supported = selectedInfo?.supported ?? false;
  const template = isDirectTemplate(format);

  const changeFormat = (next: typeof format) => {
    controller.selectFormat(next);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const reset = () => {
    controller.clearFile();
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const selectFiles = (files: FileList | null) => {
    // Only unambiguous non-template extensions can switch the source.
    // JSON and text files always keep the user's explicit format choice.
    if (!template && files?.length === 1) {
      const name = files[0].name.toLowerCase();
      const automatic = name.endsWith('.toml') ? 'realm'
        : name.endsWith('.csv') ? 'generic_csv'
        : /\.ya?ml$/.test(name) ? 'gost_v3' : null;
      if (automatic && automatic !== format) controller.selectFormat(automatic);
    }
    void controller.selectFiles(files);
    // Allow choosing the very same file again in the native picker.
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const feedback = state.preview.status === 'failed' ? state.preview.feedback : null;
  const error = feedback?.kind === 'validation' ? t(feedback.key)
    : feedback ? localizedImportError(feedback.cause, t) : null;
  const fileError = fileProblem === 'tooLarge' ? t('file.tooLarge', { max: formatBytes(MAX_IMPORT_BYTES) })
    : fileProblem === 'wrongExtension' ? t('file.wrongExtension')
      : fileProblem === 'multipleFiles' ? t('file.multipleFiles') : null;

  const busy = previewing || committing;

  return (
    <div className="rv-page imp-page">
      <header className="rv-page-head">
        <div>
          {routed && canOpenPage('/routes', me, []) && (
            <Link className="mb-1 inline-flex min-h-9 items-center gap-1.5 text-sm font-medium text-primary hover:underline" to="/routes">
              <ArrowLeft size={16} aria-hidden />{t('backToRoutes')}
            </Link>
          )}
          <h1 className="rv-title">{t('title')}</h1>
          <p className="rv-subtitle">{t('unavailable.body')}</p>
        </div>
      </header>

      <div className="imp-setup rv-card">
        <section aria-label={t('format.title')} className="imp-panel">
          <h2 className="imp-heading"><FileInput size={19} aria-hidden />{t('format.title')}</h2>
          <label className="rv-label">
            {t('format.label')}
            <select className="rv-field mt-1.5 font-normal" value={format} onChange={(event) => {
              const choice = FORMAT_REGISTRY_MIRROR.find((info) => info.id === event.target.value);
              if (choice && choice.id !== format) changeFormat(choice.id);
            }}>
              {FORMAT_REGISTRY_MIRROR.map((info) => (
                <option key={info.id} value={info.id}>
                  {t(formatLabelKey(info.id))}{isDirectTemplate(info.id) ? ' · ' + t('templates.directOnly') : ''}
                </option>
              ))}
            </select>
          </label>
          {!supported && (
            <p role="alert" className="imp-warning">
              {t('errors.IMPORT_UNSUPPORTED_FORMAT')} {t('format.unsupportedBody')}
            </p>
          )}
          {(format === 'generic_json' || format === 'generic_csv') && (
            <details className="text-xs text-muted-foreground">
              <summary className="mb-1 text-primary">{t('format.limits')}</summary>
              {t('format.genericLimits')}
            </details>
          )}
          {template ? <ImportTemplateGuide key={format} format={format} /> : <ImportSample format={format} />}
          <ImportFilePicker
            onFiles={selectFiles}
            onOpenPicker={() => fileInputRef.current?.click()}
          />
          <input
            ref={fileInputRef}
            type="file"
            accept={template ? acceptedExtensions(format) : undefined}
            className="sr-only" tabIndex={-1}
            aria-label={t('actions.selectFile')}
            onChange={(e) => selectFiles(e.currentTarget.files)}
          />
          {file ? (
            <p className="flex flex-wrap items-center gap-2 text-sm">
              <span>{t('file.selected', { name: file.name, size: formatBytes(file.size) })}</span>
              <button type="button" className={smallButtonClass} disabled={busy} onClick={reset}>
                {t('actions.clearFile')}
              </button>
            </p>
          ) : null}
          {fileError ? (
            <p role="alert" className="text-sm text-danger">{fileError}</p>
          ) : null}
          <div className="flex flex-wrap justify-between gap-2 text-xs text-muted-foreground">
            <p>{t('format.sizeLimit', { max: formatBytes(MAX_IMPORT_BYTES) })}</p>
            {supported && !template && file && (
              <p aria-live="polite">
                {detected ? t('format.detected', { format: t(formatLabelKey(detected)) }) : t('format.noDetect')}
              </p>
            )}
          </div>
        </section>
        <ImportContextPanel key={me?.user_id} defaultWorkspace={tenantId}
          workspaceId={workspaceId}
          onWorkspaceIdChange={(value) => controller.updatePlacement({ workspaceId: value })}
          ingressGroupId={ingressGroupId}
          onIngressGroupIdChange={(value) => controller.updatePlacement({ ingressGroupId: value })}
          groups={groups}
          onGroupSearch={groupSearch.load}
          pinnedNodeId={pinnedNodeId}
          onPinnedNodeIdChange={(value) => controller.updatePlacement({ pinnedNodeId: value })}
          sourceProtocol={format === 'aurora'}
          defaultProtocol={defaultProtocol}
          onDefaultProtocolChange={(value) => controller.updatePlacement({ defaultProtocol: value })}
          allowPrivateLan={allowPrivateLan}
          onAllowPrivateLanChange={(value) => controller.updatePlacement({ allowPrivateLan: value })}
        />
        <div className="imp-run">
          {error && <p role="alert" className="mr-auto text-danger">{error}</p>}
          {!error && <p className="mr-auto text-sm text-muted-foreground">
            {t(!file ? 'validation.fileRequired' : !workspaceId.trim() ? 'validation.workspaceRequired'
              : !ingressGroupId && !pinnedNodeId.trim() ? 'context.previewOnly' : 'actions.previewHint')}
          </p>}
          <button type="button" className={outcome && !submitted ? smallButtonClass : primaryButtonClass}
            disabled={busy || !supported} aria-busy={previewing}
            onClick={() => {
              if (!file) return fileInputRef.current?.click();
              if (!workspaceId.trim()) {
                const workspace = document.getElementById('imp-workspace');
                workspace?.closest('details')?.setAttribute('open', '');
                workspace?.focus();
              }
              void controller.runPreview();
            }}>
            {previewing ? t('actions.previewing') : t('preview')}
          </button>
        </div>
      </div>
      {outcome ? (
        <div ref={previewRef} tabIndex={-1} className="imp-preview">
          <ImportPreviewTable
            key={state.generation}
            rows={displayRows}
            fileWarnings={outcome.report.warnings}
            total={outcome.report.total}
            accepted={outcome.report.accepted}
            rejected={outcome.report.rejected}
          />
        </div>
      ) : null}

      <section hidden={!outcome || submitted} aria-label={t('mode.title')} className="rv-card imp-panel imp-mode">
        <h2 className="imp-heading"><ListChecks size={19} aria-hidden />{t('mode.title')}</h2>
        <fieldset disabled={committing} hidden={outcome?.items.length === 1 && issues.length === 0}>
          <legend className="sr-only">{t('mode.title')}</legend>
          <div className="imp-radios">
            {(['atomic', 'best_effort'] as BatchMode[]).map((m) => (
              <label key={m} className="flex items-center gap-1.5 text-sm">
                <input type="radio" name="import-mode" checked={mode === m} onChange={() => controller.setMode(m)} className="accent-primary" />
                {t(m === 'atomic' ? 'mode.atomic' : 'mode.bestEffort')}
              </label>
            ))}
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            {t(mode === 'atomic' ? 'mode.hintAtomic' : 'mode.hintBestEffort')}
          </p>
        </fieldset>
        {issues.length > 0 ? (
          <div role="alert" className="imp-warning space-y-2">
            {issues.map((key) => <p key={key}>{t(key)}</p>)}
          </div>
        ) : template && outcome && outcome.items.length > 0 && state.preview.status === 'ready' ? (
          <label className="imp-warning flex items-start gap-2">
            <input
              type="checkbox"
              className="mt-1 size-4 shrink-0"
              checked={state.preview.templateConfirmed}
              disabled={committing}
              onChange={(event) => controller.confirmTemplate(state.preview, event.currentTarget.checked)}
            />
            <span>
              <span className="block font-medium">
                {t('templates.confirm', { protocol: outcome.items[0].protocol.toUpperCase().replace('_', '+') })}
              </span>
              {t('templates.omitted')}
            </span>
          </label>
        ) : null}
        {outcome && (
          <p id={commitScopeHintId} className="text-sm font-medium">
            {t('commitScopeHint', { count: outcome.items.length })}
          </p>
        )}
        {unchecked > 0 && <p role="status" className="imp-warning text-sm">{t('mode.unchecked', { count: unchecked })}</p>}
        <ImportCommit key={state.generation + '-' + mode} disabled={!canCommit} busy={committing}
          describedBy={outcome ? commitScopeHintId : undefined} mode={mode}
          count={outcome?.items.length ?? 0} rejected={outcome?.report.rejected ?? 0}
          unchecked={unchecked} template={template}
          onCommit={() => void controller.runCommit(state.preview)} />
      </section>

      {receipts.length > 0 ? (
        <section ref={receiptRef} tabIndex={-1} aria-label={t('results.title')} className="rv-card imp-panel imp-receipt rv-enter" aria-live="polite">
          <h2 className="imp-heading"><ReceiptText size={19} aria-hidden />{t('results.title')}</h2>
          {submitted && (
            <div className="flex flex-wrap items-center gap-2">
              <p className="mr-auto text-sm text-muted-foreground">{t('results.repeat')}</p>
              <button className={smallButtonClass} type="button" onClick={() => {
                reset();
                document.querySelector<HTMLButtonElement>('.imp-picker')?.focus();
              }}>{t('actions.nextFile')}</button>
            </div>
          )}
          {receipts.map((receipt) => {
            const { submission } = receipt;
            const batch = t('results.batch', { number: submission.number });
            const succeeded = receipt.status === 'received' ? receipt.items.filter((item) => item.ok).length : 0;
            return (
              <article key={submission.number} aria-label={batch} className="space-y-2 rounded-xl bg-background p-4 text-sm">
                <h3 className="font-medium">
                  {batch} · {t(receipt.status === 'pending' ? 'results.inProgress' : 'results.latest')}
                </h3>
                <p className="text-muted-foreground">
                  {t(submission.generation === state.generation ? 'results.currentPreview' : 'results.earlierPreview')} ·{' '}
                  {t(submission.mode === 'atomic' ? 'results.modeAtomic' : 'results.modeBestEffort')}
                </p>
                {receipt.status === 'pending' ? (
                  <p role="status">{t('results.waiting')}</p>
                ) : receipt.status === 'unconfirmed' ? (
                  <p role="status">{t(receipt.reason === 'request' ? 'results.requestUnconfirmed' : 'results.responseUnconfirmed')}</p>
                ) : (
                  <>
                    <p>
                      {t('results.returned')} {t('results.succeeded', { count: succeeded })} ·{' '}
                      {t('results.failed', { count: receipt.items.length - succeeded })}
                    </p>
                    <button type="button" className="rv-btn imp-receipt-download"
                      onClick={() => downloadCsv(`import-batch-${submission.number}.csv`, receiptCsv(receipt, t))}>
                      <Download size={16} aria-hidden />{t('export.receipt')}
                    </button>
                    {succeeded > 0 && <p className="text-muted-foreground">{t('results.checkSync')}</p>}
                    <ol className="max-h-80 space-y-1 overflow-auto">
                      {receipt.items.map((item) => (
                        <li key={item.index} className={`rounded-lg bg-surface px-3 py-2 ${item.ok ? 'text-accent' : 'text-danger'}`}>
                          <span className="font-medium">{t('results.batchItem', { number: item.index + 1 })}</span>
                          {item.previewIndex !== undefined ? (
                            <>{' · '}<span>{t('results.previewRow', { number: item.previewIndex + 1 })}</span></>
                          ) : null}
                          {' · '}{t(item.key)}
                        </li>
                      ))}
                    </ol>
                  </>
                )}
              </article>
            );
          })}
        </section>
      ) : null}
    </div>
  );
}
