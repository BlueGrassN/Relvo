import type {
  BatchMode,
  BatchRoutesResponse,
  ImportContextInput,
  ImportPreviewOutcome,
  RouteCreateRequest,
} from './api';
import {
  detectFormatByContent, errorKeyForCode, isDirectTemplate, isFormatSupported, validateImportFile,
  type ImportFileProblem, type ImportFormatId,
} from './importLogic';
import { consistentTemplatePreview, invalidDirectUdp, submissionPreviewIndices } from './importPreviewRows';

export { previewDisplayRows } from './importPreviewRows';

interface ImportPlacement {
  workspaceId: string;
  ingressGroupId: string;
  pinnedNodeId: string;
  defaultProtocol: string;
  allowPrivateLan: boolean;
}

interface ImportInputs extends ImportPlacement {
  file: File | null;
  format: ImportFormatId;
}

type ImportFeedback =
  | { kind: 'validation'; key: 'validation.workspaceRequired' | 'validation.fileRequired' | 'validation.templateMismatch' | 'templates.udpTarget' }
  | { kind: 'request'; cause: unknown };

type BatchIssue = 'templates.ingressRequired' | 'templates.batchTooLarge';

type PreviewState =
  | { status: 'idle' }
  | { status: 'pending' }
  | { status: 'ready'; generation: number; outcome: ImportPreviewOutcome;
      templateConfirmed: boolean; batchIssues: readonly BatchIssue[] }
  | { status: 'failed'; feedback: ImportFeedback };

// The batch handler uses Axum Json's default 2 MiB limit. Measure the exact
// openapi-fetch JSON body once per preview/mode, including UTF-8 and escaping.
const MAX_BATCH_BYTES = 2 * 1024 * 1024;

function batchIssues(
  inputs: ImportInputs,
  items: RouteCreateRequest[],
  mode: BatchMode,
): readonly BatchIssue[] {
  if (!items.length) return [];
  const issues: BatchIssue[] = [];
  if ((!inputs.ingressGroupId.trim() && !inputs.pinnedNodeId.trim())
    || items.some(row => !row.ingress_group_id?.trim() && !row.pinned_ingress_node_id?.trim())) {
    issues.push('templates.ingressRequired');
  }
  if (new TextEncoder().encode(JSON.stringify({ mode, items })).byteLength > MAX_BATCH_BYTES) {
    issues.push('templates.batchTooLarge');
  }
  return issues;
}

interface ImportSubmission {
  readonly number: number;
  readonly generation: number;
  readonly mode: BatchMode;
}

interface ReceiptItem {
  readonly index: number;
  readonly previewIndex: number | undefined;
  readonly ok: boolean;
  readonly key: string;
}

export type ImportReceipt =
  | { submission: ImportSubmission; status: 'received'; items: readonly ReceiptItem[] }
  | { submission: ImportSubmission; status: 'unconfirmed'; reason: 'request' | 'response' };

interface ImportSnapshot {
  inputs: Readonly<ImportInputs>;
  generation: number;
  preview: PreviewState;
  detected: ImportFormatId | null;
  fileProblem: ImportFileProblem | null;
  mode: BatchMode;
  committing: boolean;
  pendingSubmission: ImportSubmission | null;
  latestReceipt: ImportReceipt | null;
}

interface ImportOperations {
  previewImport: (format: ImportFormatId, file: File, context: ImportContextInput) => Promise<ImportPreviewOutcome>;
  commitImport: (items: RouteCreateRequest[], mode: BatchMode) => Promise<BatchRoutesResponse>;
}

// Only keys whose copy is safe for a surfaced item receipt. Never use response params or messages.
const ITEM_ERROR_CODES = new Set([
  'UNAUTHORIZED', 'FORBIDDEN', 'NOT_FOUND', 'BAD_REQUEST', 'CONFLICT', 'RATE_LIMITED',
  'LOOP_DETECTED', 'QUOTA_EXCEEDED', 'SSRF_BLOCKED', 'INTERNAL_ERROR',
]);

function receiptItems(
  response: BatchRoutesResponse,
  mode: BatchMode,
  submitted: number,
  previewIndices: readonly number[] | null,
): readonly ReceiptItem[] | null {
  // Both batch modes echo the chosen mode and return one result for every original item.
  if (response?.mode !== mode || !Array.isArray(response.results)
    || submitted === 0 || response.results.length !== submitted) return null;
  const seen = new Set<number>();
  const items: ReceiptItem[] = [];
  for (const item of response.results) {
    if (!item || !Number.isSafeInteger(item.index) || item.index < 0 || item.index >= submitted
      || typeof item.ok !== 'boolean' || seen.has(item.index)) return null;
    // Atomic failures leave via HTTP errors, not failed entries in a success receipt.
    if ((mode === 'atomic' && !item.ok) || (item.ok ? item.error != null : item.route_id != null)) return null;
    seen.add(item.index);
    const code = item.error?.code;
    const key = item.ok ? 'results.itemOk'
      : code === 'VALIDATION_FAILED' ? 'results.itemValidation'
      : code && ITEM_ERROR_CODES.has(code) ? errorKeyForCode(code) : 'results.itemFailed';
    items.push({ index: item.index, previewIndex: previewIndices?.[item.index], ok: item.ok, key });
  }
  return items;
}

function requestContext(input: ImportPlacement): ImportContextInput {
  return {
    workspace_id: input.workspaceId.trim(),
    ingress_group_id: input.ingressGroupId || undefined,
    pinned_ingress_node_id: input.pinnedNodeId.trim() || undefined,
    default_protocol: input.defaultProtocol,
    allow_private_lan: input.allowPrivateLan,
  };
}

function samePreviewInput(a: ImportInputs, b: ImportInputs): boolean {
  if (a.file !== b.file || a.format !== b.format) return false;
  const left = requestContext(a);
  const right = requestContext(b);
  return left.workspace_id === right.workspace_id
    && left.ingress_group_id === right.ingress_group_id
    && left.pinned_ingress_node_id === right.pinned_ingress_node_id
    && left.default_protocol === right.default_protocol
    && left.allow_private_lan === right.allow_private_lan;
}

export function currentPreview(state: Readonly<ImportSnapshot>): ImportPreviewOutcome | null {
  return state.preview.status === 'ready' && state.preview.generation === state.generation
    ? state.preview.outcome
    : null;
}

export function previewForCommit(state: Readonly<ImportSnapshot>): ImportPreviewOutcome | null {
  const outcome = currentPreview(state);
  if (state.preview.status !== 'ready' || state.preview.batchIssues.length
    || (isDirectTemplate(state.inputs.format) && !state.preview.templateConfirmed)) return null;
  return !state.committing && outcome && outcome.items.length > 0 && !invalidDirectUdp(outcome.items) ? outcome : null;
}

/** One page-local state source; operations are injected without altering their wire payloads. */
export function createImportPreviewController(operations: ImportOperations) {
  let state: Readonly<ImportSnapshot> = {
    inputs: {
      format: 'realm', file: null, workspaceId: '', ingressGroupId: '',
      pinnedNodeId: '', defaultProtocol: 'tcp', allowPrivateLan: false,
    },
    generation: 0,
    preview: { status: 'idle' },
    detected: null,
    fileProblem: null,
    mode: 'best_effort',
    committing: false,
    pendingSubmission: null,
    latestReceipt: null,
  };
  let submissionNumber = 0;
  let sourceGeneration = state.generation;
  const listeners = new Set<() => void>();
  const publish = (change: Partial<ImportSnapshot>) => {
    state = { ...state, ...change };
    for (const listener of listeners) listener();
  };

  const invalidate = (change: Partial<ImportSnapshot>) => {
    publish({ ...change, generation: state.generation + 1, preview: { status: 'idle' } });
  };

  const updatePlacement = (change: Partial<ImportPlacement>) => {
    const inputs = { ...state.inputs, ...change };
    if (samePreviewInput(inputs, state.inputs)) publish({ inputs });
    else invalidate({ inputs });
  };

  const replaceSource = (format: ImportFormatId, file: File | null, fileProblem: ImportFileProblem | null = null) => {
    // A source change retires sniffing as well as preview, even when the same File is picked again.
    const generation = state.generation + 1;
    sourceGeneration = generation;
    invalidate({ inputs: { ...state.inputs, format, file }, fileProblem, detected: null });
    return generation;
  };

  const selectFile = async (file: File | null) => {
    const { format } = state.inputs;
    const problem = file ? validateImportFile(file.name, file.size, format) : null;
    const generation = replaceSource(format, problem ? null : file, problem);
    if (!file || problem || generation !== sourceGeneration || isDirectTemplate(format) || !isFormatSupported(format)) return;

    // Display-only sniff, never used to construct routes or their preview context.
    let detected: ImportFormatId | null = null;
    try {
      detected = detectFormatByContent(await file.text());
    } catch {
      // An unreadable file has no detected format label.
    }
    if (generation === sourceGeneration) publish({ detected });
  };

  const selectFiles = async (files: ArrayLike<File> | null) => {
    if (files && files.length > 1) {
      replaceSource(state.inputs.format, null, 'multipleFiles');
      return;
    }
    return selectFile(files?.[0] ?? null);
  };

  const runPreview = async () => {
    if (state.committing || state.preview.status === 'pending') return;
    const { format, file } = state.inputs;
    const context = requestContext(state.inputs);
    const generation = state.generation + 1;
    if (!context.workspace_id || !file) {
      const key = !context.workspace_id ? 'validation.workspaceRequired' : 'validation.fileRequired';
      publish({ generation, preview: { status: 'failed', feedback: { kind: 'validation', key } } });
      return;
    }
    publish({ generation, preview: { status: 'pending' } });
    if (state.generation !== generation) return;
    try {
      const outcome = await operations.previewImport(format, file, context);
      if (state.generation !== generation) return;
      if (invalidDirectUdp(outcome.items)) {
        publish({ preview: { status: 'failed', feedback: { kind: 'validation', key: 'templates.udpTarget' } } });
        return;
      }
      if (!consistentTemplatePreview(outcome, format, context)) {
        publish({ preview: { status: 'failed', feedback: { kind: 'validation', key: 'validation.templateMismatch' } } });
        return;
      }
      publish({ preview: {
        status: 'ready', generation, outcome, templateConfirmed: false,
        batchIssues: batchIssues(state.inputs, outcome.items, state.mode),
      } });
    } catch (cause) {
      if (state.generation === generation) publish({ preview: { status: 'failed', feedback: { kind: 'request', cause } } });
    }
    // The current request alone leaves pending status; an old finally cannot release a newer request's busy state.
  };

  const clearConfirmation = (): PreviewState => state.preview.status === 'ready' && isDirectTemplate(state.inputs.format)
    ? { ...state.preview, templateConfirmed: false }
    : state.preview;

  // Only an event from the currently displayed preview can authorize this submission.
  const confirmTemplate = (preview: PreviewState, checked: boolean) => {
    if (preview !== state.preview || state.committing || !isDirectTemplate(state.inputs.format)
      || preview.status !== 'ready' || preview.outcome.items.length === 0 || preview.batchIssues.length) return;
    publish({ preview: { ...preview, templateConfirmed: checked } });
  };

  const runCommit = async (expected = state.preview) => {
    if (expected !== state.preview) return;
    const outcome = previewForCommit(state);
    if (!outcome) return;
    const { mode, generation } = state;
    const { format } = state.inputs;
    publish({ committing: true, preview: clearConfirmation() });
    // Lock before dispatch to prevent concurrent submits. Recheck if publishing caused an input change.
    if (state.generation !== generation || state.mode !== mode) {
      publish({ committing: false });
      return;
    }
    const submission: ImportSubmission = { number: ++submissionNumber, generation, mode };
    const submittedItems = outcome.items;
    const submittedCount = submittedItems.length;
    let previewIndices: readonly number[] | null = null;
    try {
      previewIndices = submissionPreviewIndices(outcome, format, submittedItems);
    } catch {
      // Unreadable preview details must not block dispatch or alter receipt confirmation.
    }
    try {
      // Do not display a pending submission or notify listeners before invoking the adapter.
      const response = operations.commitImport(submittedItems, mode);
      publish({ pendingSubmission: submission });
      const items = receiptItems(await response, submission.mode, submittedCount, previewIndices);
      const latestReceipt: ImportReceipt = items ? { submission, status: 'received', items }
        : { submission, status: 'unconfirmed', reason: 'response' };
      publish({ committing: false, pendingSubmission: null, latestReceipt });
    } catch {
      publish({
        committing: false, pendingSubmission: null,
        latestReceipt: { submission, status: 'unconfirmed', reason: 'request' },
      });
    }
  };

  return {
    getSnapshot: () => state,
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    selectFile,
    selectFiles,
    selectFormat: (format: ImportFormatId) => { replaceSource(format, null); },
    clearFile: () => { replaceSource(state.inputs.format, null); },
    updatePlacement,
    prefillWorkspace(tenantId: string) {
      // A late session response must not overwrite a manually entered workspace.
      if (tenantId && !state.inputs.workspaceId) updatePlacement({ workspaceId: tenantId });
    },
    setMode(mode: BatchMode) {
      if (mode === state.mode) return;
      const preview = clearConfirmation();
      if (preview.status === 'ready') {
        publish({ mode, preview: { ...preview, batchIssues: batchIssues(state.inputs, preview.outcome.items, mode) } });
      } else publish({ mode });
    },
    confirmTemplate,
    runPreview,
    runCommit,
  };
}

export type ImportPreviewController = ReturnType<typeof createImportPreviewController>;
