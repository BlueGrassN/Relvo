import { useMemo, useState } from 'react';
import { pathIssue, pathPatch, reuseSelection, unchangedHops, type PathInventory, type PathSelection } from '../paths';
import { buildUpdatePayload, emptyRouteForm, routeFormFromResponse, type RouteFormState } from '../routeForm';
import type { RouteWizardProps } from '../RouteWizard';
import { applySlotPatch } from '../wizardDraft';
import { ruleManagement } from '../routeAccess';

function openDraft(props: RouteWizardProps, inventory: PathInventory) {
  const { initial, workspaceId, startGroupId, startPath, reuseRoute, variant } = props;
  if (ruleManagement(initial ?? reuseRoute)) {
    return { form: emptyRouteForm(workspaceId), selection: null, blocked: true };
  }
  const admin = variant === 'admin';
  if (initial) {
    return { form: routeFormFromResponse(initial, admin ? inventory.pathEditor?.hop : undefined), selection: admin ? reuseSelection(initial, inventory) : null };
  }
  const form = { ...emptyRouteForm(workspaceId), ingress_group_id: startGroupId ?? '' };
  if (!admin) return { form, selection: null };
  form.pinned_ingress_node_id = props.startNodeId ?? '';
  if (reuseRoute) {
    // Start from a blank rule. Never copy destinations, listener ports, limits
    // other than speed, credentials or overrides from the source rule.
    const blocked = { form, selection: null, blocked: true };
    if (!workspaceId || reuseRoute.workspace_id !== workspaceId || !Array.isArray(reuseRoute.hops)) return blocked;
    if (reuseRoute.hops.length) {
      if (!startPath || !reuseSelection(reuseRoute, inventory)) return blocked;
      const copy = { ...form, ...pathPatch(startPath) };
      if (!unchangedHops(copy, reuseRoute) || copy.ingress_group_id !== reuseRoute.ingress_group_id
        || copy.pinned_ingress_node_id !== (reuseRoute.pinned_ingress_node_id ?? '')) return blocked;
    }
    form.protocol = reuseRoute.protocol;
    form.ingress_group_id = reuseRoute.ingress_group_id ?? '';
    form.pinned_ingress_node_id = reuseRoute.pinned_ingress_node_id ?? '';
    form.default_rate_bps = String(reuseRoute.rate_limit?.default_rate_bps ?? 0);
    form.bandwidth_up_bps = String(reuseRoute.bandwidth_up_bps ?? '');
    form.bandwidth_down_bps = String(reuseRoute.bandwidth_down_bps ?? '');
  }
  return { form: startPath ? { ...form, ...pathPatch(startPath) } : form, selection: startPath ?? null };
}

const displayTags = (value: string) => value.replace(/[\r\n]/g, '');

export function useRuleDraft(props: RouteWizardProps) {
  const { userId, groups, nodes, groupMembers, variant, initial } = props;
  const inventory: PathInventory = props.pathInventory ?? { userId, groups, nodes, members: groupMembers ?? [] };
  const [opened] = useState(() => ({
    ...openDraft(props, inventory), routeId: initial?.id, revision: initial?.config_revision, userId, variant,
  }));
  const [form, setForm] = useState(opened.form);
  const [selection, setSelection] = useState(opened.selection);
  const patch = (next: Partial<RouteFormState>) => setForm(current => ({ ...current, ...next }));
  const selectPath = (selection: PathSelection | null, next: Partial<RouteFormState>) => {
    setSelection(selection);
    patch(next);
  };
  const issue = pathIssue(form, selection, inventory, initial);

  const [slotExtra, setSlotExtra] = useState<Record<string, unknown>>({});
  const ruleDraft = useMemo<Record<string, unknown>>(() => ({ ...form, ...slotExtra }), [form, slotExtra]);
  const onPatchDraft = (slotPatch: Record<string, unknown>) => {
    const applied = applySlotPatch(form, slotPatch);
    setForm(applied.form);
    if (Object.keys(applied.extra).length > 0) setSlotExtra(prev => ({ ...prev, ...applied.extra }));
  };

  const updatePayload = () => {
    const update = buildUpdatePayload(form, opened.form, inventory.pathEditor?.hop);
    // Single-line inputs strip line breaks from stored tags.
    if (displayTags(opened.form.tags_text) === displayTags(form.tags_text)) delete update.tags;
    // A list refresh must never upgrade the revision of an open draft.
    if (opened.revision !== undefined) update.expected_config_revision = opened.revision;
    return update;
  };

  return {
    inventory, selection, selectPath, issue, form, patch, ruleDraft, onPatchDraft, updatePayload,
    blocked: ('blocked' in opened && opened.blocked) || opened.routeId !== initial?.id || opened.variant !== variant
      || opened.userId !== userId || (variant === 'admin' && !initial && props.reuseRoute
        && (props.reuseRoute.workspace_id !== props.workspaceId || form.workspace_id !== props.workspaceId)),
  };
}
