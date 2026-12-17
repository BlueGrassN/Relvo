import type { PathInventory } from '../paths/inventory';
import { destinationHost, destinationPort } from '../destinations/parse';
import type { Draft } from '../destinations/batch';
import { emptyTarget, validateRouteForm, type RouteFormState } from '../routeForm';
import type { BatchMode, BatchRoutesResponse } from '../routesApi';

export function prepareRows(form: RouteFormState, drafts: readonly Draft[], transports?: PathInventory['transports']) {
  const items = drafts.map(({ host, port, remark }) => ({
    ...form, remark, targets: [{ ...emptyTarget(), host: destinationHost(host) ?? '', port: destinationPort(port) ?? '' }],
  }));
  const errors = items.map(item => validateRouteForm(item, 'admin', undefined, undefined, transports));
  const common = Object.entries(errors[0] ?? {}).find(([key]) => !key.startsWith('targets.'));
  const rowErrors = errors.map(e => e['targets.0.host'] || e['targets.0.port'] || '');
  return { items, common, rowErrors };
}

// A missing or contradictory receipt is not proof any write failed. Never
// offer to repeat a request if we cannot match its results to individual rows.
export function receiptFor(mode: BatchMode, drafts: Draft[], response: BatchRoutesResponse) {
  if (response?.mode !== mode || !Array.isArray(response.results) || response.results.length !== drafts.length) {
    return null;
  }
  const ordered = drafts.every((_, index) => {
    const row = response.results[index];
    return row?.index === index && (
      (row.ok === true && row.error == null && (row.route_id == null || typeof row.route_id === 'string')) ||
      (mode === 'best_effort' && row.ok === false && row.route_id == null)
    );
  });
  if (!ordered) return null;
  const failed = drafts.filter((_, index) => !response.results[index].ok);
  return { rows: response.results, failed, created: drafts.length - failed.length };
}

export type Receipt = NonNullable<ReturnType<typeof receiptFor>>;
