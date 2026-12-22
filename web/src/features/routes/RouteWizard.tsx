import { SERVER_FIELDS, publicGroupAddresses } from './wizardDraft';
import { IngressPages } from '../portal/IngressPages';
import type { MemberIngress } from '../portal/memberIngress';
import { NoIngress, isIngress, ReuseIngress } from './IngressChoice';
import { isApiClientError } from '../../api/client';
import { Panel, usePanel } from '../../components/shared/Panel';
import { useMemo, useRef, useState, type ComponentType } from 'react';
import { Tags, Route, TriangleAlert, Network, Gauge } from 'lucide-react';
import { linkModePatch } from './wizardDraft';
import { ProtocolField } from './wizard/ProtocolField';
import { ListenerSettings } from './wizard/ListenerSettings';
import { catalogScope } from './paths/catalog';
import { entryOptions } from './paths/entries';
import { ReverseEntry, reverseHop } from './paths/ReverseEntry';
import { DirectEntry } from './paths/DirectEntry';
import { PathPicker, effectivePath, pathPatch, type PathInventory, type PathSelection } from './paths';
import { useRouteTargetEditor } from '../../app/plugins';
import { RulePreview } from './wizard/RulePreview';
import { RateSelector } from './limits';
import { useRuleDraft } from './wizard/useRuleDraft';
import { ruleManagement } from './routeAccess';
import { useWizardFocus } from './wizard/useWizardFocus';
import './rule-dialog.css';
import { useTranslation } from 'react-i18next';
import { FormField } from './RuleField';
import type { RelvoWizardSlotProps } from '@/app/plugins';
import { RuleBilling } from './wizard/RuleBilling';
import { AdvancedSection } from './wizard/AdvancedSection';
import { inputClass, HopsEditor, TargetsEditor } from './RouteEditors';
import {
  billingFactors,
  hopLimit,
  buildCreatePayload,
  deriveMatcherValue,
  isFreeMultiplier,
  portSpan,
  validateRouteForm,
  udpTunnelIssue,
  MAX_PORT_SPAN,
  formatMultiplier,
  emptyHop,
  type GroupMemberLike,
  type RouteFormState,
} from './routeForm';
import { localizedError } from './routeErrors';
import type { IngressPinCheck } from './routeIngressPin';
import { RouteCheckResult } from './wizard/RouteCheckResult';
import {
  createRoute, previewCreateRoute, previewUpdateRoute, updateRoute,
  type NodeGroupResponse, type NodeResponse, type RoutePreviewResponse, type RouteResponse,
} from './routesApi';

export { applySlotPatch, useRouteGroups } from './wizardDraft';

export type RouteWizardProps = (
  | { variant: 'admin'; initial?: RouteResponse | null }
  | { variant: 'portal'; initial?: never }
) & {
  workspaceId?: string;
  workspaceGuard?: () => boolean;
  startGroupId?: string;
  startNodeId?: string;
  userId?: string;
  startPath?: PathSelection;
  pathInventory?: PathInventory;
  reuseRoute?: RouteResponse;
  memberIngress?: MemberIngress;
  loadingGroups?: boolean;
  retryGroups?: () => void;
  groups: readonly NodeGroupResponse[];
  showGroupAddress?: boolean;
  groupMembers?: readonly GroupMemberLike[];
  pinOutsideGroup?: IngressPinCheck;
  nodes: readonly NodeResponse[];
  onClose: () => void;
  onSaved: (route: RouteResponse) => void;
  /** Plugin wizard slots (`routeWizardSlots`): rendered inside the editor with `ruleDraft` bound to this form (see {@link applySlotPatch}). */
  slots?: readonly ComponentType<RelvoWizardSlotProps>[];
}

type LinkMode = RouteFormState['link_mode'];

/** Portal variant drops hops, advanced settings and multiplier overrides. */
export function RouteWizard(props: RouteWizardProps) {
  const { variant, initial, workspaceId, groups, memberIngress, loadingGroups, retryGroups, showGroupAddress,
    groupMembers, pinOutsideGroup, nodes, slots, onClose, onSaved, userId, reuseRoute } = props;
  const { t, i18n } = useTranslation('routes');
  const isPortal = variant === 'portal';
  const targetEditor = useRouteTargetEditor(variant);
  const { inventory, selection, selectPath, issue, form, patch, ruleDraft, onPatchDraft, updatePayload, blocked } = useRuleDraft(props);
  const inlinePath = !isPortal && !initial && form.direction === 'forward' && (!form.hops.length || !!selection)
    && !!catalogScope(inventory.userId, form.workspace_id);
  const compact = !inlinePath && !isPortal && !!selection;
  const [attempted, setAttempted] = useState(false);
  const changeEntry = (fields: Partial<RouteFormState>) => {
    if (!inlinePath || !selection) return patch(fields);
    const path = { ...effectivePath(selection), name: '',
      group: fields.ingress_group_id ?? form.ingress_group_id,
      pin: fields.pinned_ingress_node_id ?? form.pinned_ingress_node_id };
    const next = { scope: selection.scope, path };
    selectPath(next, pathPatch(next));
  };
  const Destination = targetEditor?.Editor ?? TargetsEditor;
  const [rejected, setErrors] = useState<Record<string, string>>({});
  const [failure, setFailure] = useState<{ message: string; draft?: RouteFormState } | null>(null);
  // A field rejection applies only to the submitted draft. Keep general failures visible.
  const submitError = failure && (!failure.draft || failure.draft === form) ? failure.message : null;
  const [showFreeConfirm, setShowFreeConfirm] = useState<'save' | 'preview' | false>(false);
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [preview, setPreview] = useState<{ draft: RouteFormState; data: RoutePreviewResponse } | null>(null);
  const locked = useRef(false);
  const editor = usePanel(onClose);
  const confirmation = usePanel(() => setShowFreeConfirm(false));
  const panel = useWizardFocus(rejected, failure?.message ?? null);
  const ingressGroup = useMemo(
    () => groups.find((g) => g.id === form.ingress_group_id) ?? null,
    [groups, form.ingress_group_id],
  );
  const ingressOptions = retryGroups ? [] : groups.filter(isIngress);
  const [sourceId, setSourceId] = useState('');
  const source = memberIngress?.routes.find(rule => rule.id === sourceId
    && (rule.ingress_group_id ?? '') === form.ingress_group_id
    && (rule.pinned_ingress_node_id ?? '') === form.pinned_ingress_node_id);
  const maxHops = hopLimit(form, inventory.maxHops, initial);
  const maxPorts = targetEditor?.portSpanLimit?.(form) ?? MAX_PORT_SPAN;
  const checkForm = () => {
    const errors = validateRouteForm(form, variant, targetEditor?.validateMultiple, initial, inventory.transports, inventory, maxPorts);
    if (!initial && !form.ingress_group_id && (!form.pinned_ingress_node_id
      || (!isPortal && entryOptions(inventory).choices(form.pinned_ingress_node_id).length > 1))) errors.ingress_group_id = 'chooseGroup';
    if (memberIngress && (!source || !memberIngress.allowUdp && form.protocol !== 'tcp')) errors.ingress_group_id = 'chooseRule';
    return errors;
  };
  // Update invalid fields as they are corrected, but move focus only on submit.
  const errors = !submitError && Object.keys(rejected).length ? checkForm() : rejected;
  const err = (key: string) => (errors[key] ? t(`validation.${errors[key]}`) : undefined);
  const groupAddress = showGroupAddress && (!workspaceId || workspaceId === form.workspace_id)
    ? publicGroupAddresses(ingressGroup) : '';
  const factors = useMemo(
    () => billingFactors(form, ingressGroup, { allGroups: groups, members: groupMembers ?? [], pathEditor: inventory.pathEditor }),
    [form, ingressGroup, groups, groupMembers, inventory.pathEditor],
  );
  // B2: arm FREE confirm on exact 0 OR when an unresolved leg could zero the product.
  const free = isFreeMultiplier(factors.effectiveBps) || factors.mayBeFree;
  const clearHint = initial ? t('wizard.clearField') : undefined;
  const span = form.port_mode === 'custom' ? portSpan(form.listen_port_start, form.listen_port_end.trim() || form.listen_port_start) : null;
  const pinConflict = () => !isPortal && !initial && pinOutsideGroup?.(form) === true;
  const invalidPin = pinConflict();
  const pinnedError = invalidPin ? t('validation.pinNotInGroup') : err('pinned_ingress_node_id');
  const invalidEntry = () => {
    if (!pinConflict() && !issue) return false;
    setErrors(checkForm());
    setShowFreeConfirm(false);
    return true;
  };

  const runRequest = async (mode: 'preview' | 'save') => {
    if (locked.current || invalidEntry()) return;
    if (showFreeConfirm) {
      const current = checkForm();
      if (Object.keys(current).length) {
        setShowFreeConfirm(false);
        setErrors(current);
        return;
      }
    }
    if (props.workspaceGuard && !props.workspaceGuard()) {
      setShowFreeConfirm(false);
      return setFailure({ message: t('billing:setup.expired') });
    }
    locked.current = true;
    if (showFreeConfirm) confirmation.close();
    const checkingDraft = mode === 'preview';
    if (checkingDraft) setChecking(true);
    else setBusy(true);
    setFailure(null);
    try {
      const confirmed = <T extends { multiplier_override_bps?: number | null }>(body: T) =>
        showFreeConfirm === mode && body.multiplier_override_bps === 0 ? { ...body, confirm_free_rate: true } : body;
      if (checkingDraft) {
        const data = initial ? await previewUpdateRoute(initial.id, confirmed(updatePayload())) : await previewCreateRoute(confirmed(buildCreatePayload(form, inventory.pathEditor?.hop)));
        setPreview({ draft: form, data });
        return;
      }
      const saved = initial ? await updateRoute(initial.id, confirmed(updatePayload())) : await createRoute(confirmed(buildCreatePayload(form, inventory.pathEditor?.hop)));
      editor.finish(() => onSaved(saved));
    } catch (e) {
      const field = isApiClientError(e) ? e.params.field : undefined;
      const fieldError = field && SERVER_FIELDS.has(field);
      setFailure({ message: localizedError(e, t), draft: checkingDraft || fieldError ? form : undefined });
      if (fieldError) {
        setErrors({ [field]: field.startsWith('listen_port') ? 'portConflict' :
          field === 'ingress_group_id' ? 'chooseGroup' : field === 'pinned_ingress_node_id' ? 'pinNotInGroup' : 'checkValue' });
      }
      if (!checkingDraft) {
        locked.current = false;
        setBusy(false);
      }
    } finally {
      if (checkingDraft) {
        locked.current = false;
        setChecking(false);
      }
    }
  };

  const onAction = (mode: 'preview' | 'save') => {
    if (locked.current) return;
    setPreview(null);
    setAttempted(true);
    setFailure(null);
    if (invalidEntry()) return;
    const errs = checkForm();
    setErrors(errs);
    if (Object.keys(errs).length) return;
    if (free && (mode === 'save' || factors.source === 'override')) { setShowFreeConfirm(mode); return; }
    void runRequest(mode);
  };

  const title = initial ? t('wizard.editTitle') : t('wizard.createTitle');
  const managed = initial?.hops?.some(hop => (hop.origin && hop.origin !== 'local') || hop.grant_id || ('proof' in hop && hop.proof != null));
  const readOnly = !targetEditor && ((initial?.targets?.length ?? 0) > 1 || form.targets.length > 1);
  const access = ruleManagement(initial ?? reuseRoute);
  if (access || managed || readOnly || blocked || (props.workspaceGuard && (!workspaceId || form.workspace_id !== workspaceId))) return (
    <Panel panel={editor} className="rt-modal" icon={Route} title={title}>
      <div className="rv-panel-body"><p role="alert">{t(access ? 'management.' + access
        : managed ? 'wizard.managed' : readOnly ? 'targets.readOnly' : 'wizard.unavailable')}</p></div>
    </Panel>
  );
  if (memberIngress?.reason) return (
    <Panel panel={editor} className="rt-modal" icon={Route} title={title}>
      <div className="rv-panel-body"><IngressPages source={memberIngress} /></div>
    </Panel>
  );

  if (props.pathInventory && !isPortal && !initial && !reuseRoute && !selection && !ingressOptions.length
      && !inventory.pending && !inventory.retry && !loadingGroups && !retryGroups && !form.ingress_group_id && !form.pinned_ingress_node_id) {
    return (
      <Panel panel={editor} className="rt-modal" icon={Route} title={title}>
        <div className="rv-panel-body"><NoIngress portal={false} emptyNodes={!nodes.length} /></div>
      </Panel>
    );
  }

  const remark = (
    <FormField id="wiz-remark" label={t('fields.remark')}>
      <input id="wiz-remark" placeholder={t('fields.remarkExample')} className={inputClass} value={form.remark} onChange={(e) => patch({ remark: e.target.value })} />
    </FormField>
  );
  const reverse = form.direction === 'reverse';
  const hasPath = !!form.hops.length || reverse;
  const tunnelIssue = !selection && udpTunnelIssue(form, initial, inventory.transports);
  const entry = (
    <div className="min-w-0">
      {!isPortal && form.direction === 'reverse' ? (
        <ReverseEntry inventory={inventory} form={form} patch={patch} error={err('ingress_group_id')} pinError={pinnedError} />
      ) : selection && !inlinePath ? <>
        {groupAddress && <p className="break-all text-xs text-muted-foreground">
          {t('fields.groupGeoDns', { addresses: groupAddress })}
        </p>}
        {err('ingress_group_id') && <p role="alert" tabIndex={-1} className="rt-error">{err('ingress_group_id')}</p>}
        {pinnedError && <p role="alert" tabIndex={-1} className="rt-error">{pinnedError}</p>}
      </> : memberIngress ? <ReuseIngress source={memberIngress} selected={source} onSelect={setSourceId} patch={patch}
        error={err('ingress_group_id') || pinnedError} /> : <>
        {!ingressOptions.length && <NoIngress emptyNodes={!nodes.length && !inventory.pending && !inventory.retry} portal={isPortal} loading={loadingGroups} retry={retryGroups} />}
        <DirectEntry inventory={!isPortal && !initial && (inlinePath || ((!props.startGroupId || props.startNodeId) && !form.hops.length)) ? inventory : undefined}
          form={form} patch={changeEntry} id="wiz-entry" exclude={inlinePath ? form.hops.map(h => h.node_id) : undefined}
          error={!form.ingress_group_id && !form.pinned_ingress_node_id && errors.ingress_group_id ? t('paths:pickEntry') : undefined}>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="min-w-0 space-y-1.5">
              <FormField id="wiz-ingress" label={t('fields.ingressGroup')} error={err('ingress_group_id')}
                hint={ingressGroup ? `${t('fields.groupMultiplier')}: ${formatMultiplier(ingressGroup.multiplier_bps, i18n.language)} · ${t('fields.groupOverhead')}: ${formatMultiplier(ingressGroup.overhead_factor_bps, i18n.language)}` : undefined}>
                <select id="wiz-ingress" className={inputClass} value={form.ingress_group_id} aria-describedby={groupAddress ? 'wiz-ingress-geodns' : undefined}
                  onChange={(e) => changeEntry({ ingress_group_id: e.target.value })}>
                  <option value="">{t('fields.noGroup')}</option>
                  {form.ingress_group_id && !ingressOptions.some(g => g.id === form.ingress_group_id) &&
                    <option value={form.ingress_group_id}>{t('fields.retainedGroup')}</option>}
                  {ingressOptions.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                </select>
              </FormField>
              {groupAddress ? <p id="wiz-ingress-geodns" className="break-all text-xs text-muted-foreground">{t('fields.groupGeoDns', { addresses: groupAddress })}</p> : null}
            </div>
            <FormField id="wiz-pinned" label={t('fields.pinnedIngressNode')} hint={initial && !form.pinned_ingress_node_id ? clearHint : undefined} error={pinnedError}>
              <select id="wiz-pinned" className={inputClass} value={form.pinned_ingress_node_id} onChange={(e) => changeEntry({ pinned_ingress_node_id: e.target.value })}
                aria-invalid={invalidPin ? true : undefined} aria-describedby={invalidPin ? 'wiz-pinned-error' : undefined}>
                <option value="">{t('fields.noPin')}</option>
                {form.pinned_ingress_node_id && !nodes.some(n => n.id === form.pinned_ingress_node_id) &&
                  <option value={form.pinned_ingress_node_id}>{t('fields.retainedNode')}</option>}
                {nodes.map((n) => <option key={n.id} value={n.id}
                  disabled={!initial && (pinOutsideGroup?.({ ...form, pinned_ingress_node_id: n.id }) || (inlinePath && form.hops.some(h => h.node_id === n.id)))}>
                  {n.name} · {t('nodes:status.' + n.status)}
                </option>)}
              </select>
            </FormField>
          </div>
        </DirectEntry>
      </>}
    </div>
  );
  const pathOptions = !isPortal && (!inlinePath || !selection) && (
    <details className="rt-fold rt-tunnel" open={!inlinePath && (hasPath || !!issue) || undefined}>
      <summary><Network size={17} aria-hidden />{t(inlinePath ? 'wizard.advancedPath' : hasPath ? 'wizard.path' : 'wizard.usePath')}</summary>
      <div className="space-y-3">
        {!selection && (
          <FormField id="wiz-direction" label={t('fields.direction')} error={err('direction')} hint={reverse ? t('fields.directionHint') : undefined}>
            <select id="wiz-direction" className={inputClass} value={form.direction}
              onChange={e => patch(e.target.value === 'reverse'
                ? { direction: 'reverse', link_mode: 'single', hops: [reverseHop()] }
                : { direction: 'forward', link_mode: 'direct', hops: [] })}>
              <option value="forward">{t('direction.forward')}</option>
              <option value="reverse" disabled={(form.direction !== 'reverse' && (!!form.hops.length
                || form.protocol === 'tcp_udp' || form.matcher_type !== 'port' || form.targets.length !== 1))}>{t('direction.reverse')}</option>
            </select>
          </FormField>
        )}
        {inlinePath && <button type="button" className="rv-btn" onClick={() =>
          selectPath(null, { link_mode: 'single', hops: [emptyHop()] })}>
          {t('paths:manual')}
        </button>}
        {!inlinePath && !isPortal && form.direction !== 'reverse' && (
          <PathPicker inventory={inventory} form={form} initial={initial} selection={selection} onSelect={selectPath} />
        )}
        {!isPortal && !selection && form.direction !== 'reverse' && form.hops.length > 0 && form.hops[0]?.scheme !== inventory.pathEditor?.scheme && <>
          <FormField id="wiz-link" label={t('linkMode.title')} hint={t('linkMode.hint')}>
            <select id="wiz-link" className={inputClass} value={form.link_mode} onChange={(e) => patch(linkModePatch(form, e.target.value as LinkMode))}>
              <option value="single">{t('linkMode.single')}</option>
              <option value="multi" disabled={maxHops < 2}>{t('linkMode.multi', { max: maxHops })}</option>
            </select>
          </FormField>
          <HopsEditor inventory={inventory} maxHops={maxHops} form={form} nodes={nodes} errors={errors} onPatch={patch} />
        </>}
      </div>
    </details>
  );

  return (
    <Panel panel={editor} className="rt-modal" icon={Route} title={title} busy={busy} wide>
      <div className="rv-panel-body rt-modal-body" ref={panel} tabIndex={-1} aria-label={title}>
        {props.workspaceGuard && <p className="rt-info break-all">{t('billing:setup.target', { workspace: workspaceId })}</p>}
        {submitError && <p tabIndex={-1} role="alert" className="rt-error">{submitError}</p>}
        {!initial && !isPortal && reuseRoute && <p className="rt-info">{t('wizard.reuse')}</p>}
        <fieldset disabled={busy || checking} className="rt-step rt-editor min-w-0">
          {inlinePath ? (
            <PathPicker inventory={inventory} form={form} selection={selection} onSelect={selectPath}
              inlineRule={{ entry, onSaving: setBusy, submitted: attempted }} />
          ) : pathOptions}
          <div className="rt-entry-fields">
            {!inlinePath && entry}
            <div className="min-w-0 space-y-3">
              <ListenerSettings compact={compact} invalid={issue === 'errors.mode' || issue === 'errors.udpOptions'}>
                <div className="grid gap-3 grid-cols-2">
                  <ProtocolField form={form} initial={initial} allowUdp={memberIngress?.allowUdp} onPatch={patch} />
                  <FormField id="wiz-port-mode" label={t('fields.portMode')}>
                    <select id="wiz-port-mode" className={inputClass} value={form.port_mode} onChange={(e) => patch({ port_mode: e.target.value as 'auto' | 'custom' })}>
                      <option value="auto">{t('portMode.auto')}</option>
                      <option value="custom">{t('portMode.custom')}</option>
                    </select>
                  </FormField>
                </div>
                {form.port_mode === 'custom' ? (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <FormField id="wiz-port-start" label={t('fields.listenPortStart')} error={err('listen_port_start')}>
                      <input id="wiz-port-start" placeholder="20001" className={inputClass} inputMode="numeric" value={form.listen_port_start} onChange={(e) => patch({ listen_port_start: e.target.value })} />
                    </FormField>
                    <FormField id="wiz-port-end" label={t('fields.listenPortEnd')} error={err('listen_port_end')}>
                      <input id="wiz-port-end" placeholder={form.listen_port_start || t('fields.samePort')} className={inputClass} inputMode="numeric" value={form.listen_port_end} onChange={(e) => patch({ listen_port_end: e.target.value })} />
                    </FormField>
                    <p className="self-end pb-2 text-xs text-muted-foreground">
                      {t('fields.portSpanHint', { span: span ?? '—', max: maxPorts })} · {t('fields.matcherDerived', { value: deriveMatcherValue(form) || '—' })}
                    </p>
                  </div>
                ) : null}
              </ListenerSettings>
            </div>
          </div>
          {tunnelIssue && <p role="alert" tabIndex={-1} className="rt-error">
            {t(tunnelIssue === 'errors.udpOptions' ? 'paths:errors.udpOptions' : 'validation.udpTunnel')}
          </p>}
          <Destination form={form} errors={errors} onPatch={({ targets }) => patch({ targets })} />
          {remark}
          {!isPortal && <RulePreview form={form} initial={initial} inventory={inventory} />}
          {inlinePath && pathOptions}
          <details className="rt-extras" open={compact || form.default_rate_bps !== '0' || (!workspaceId && !initial) || free || !!initial?.multiplier_override_bps || form.matcher_type === 'tls_sni' || undefined}>
            <summary>{t(isPortal ? 'wizard.memberOptions' : 'wizard.options')}</summary>
            <div className="rt-editor-options">
              {!isPortal && <details className="rt-fold rt-speed" open={compact || form.default_rate_bps !== '0' || undefined}>
                <summary><Gauge size={17} aria-hidden />{t('console:speed')}</summary>
                <RateSelector id="rate-speed" value={form.default_rate_bps} error={err('default_rate_bps')}
                  onChange={value => patch({ default_rate_bps: value })} userId={userId} workspaceId={form.workspace_id} />
              </details>}
              <details className="rt-fold" open={(!workspaceId && !initial) || form.matcher_type === 'tls_sni' || undefined}>
                <summary><Tags size={17} aria-hidden />{t(isPortal ? 'wizard.more' : 'wizard.metadata')}</summary>
                <div className="grid gap-3 sm:grid-cols-2">
                  <FormField id="wiz-matcher-type" label={t('fields.matcherType')} error={err('matcher_type')} hint={t('fields.matcherHint')}>
                    <select id="wiz-matcher-type" className={inputClass} value={form.matcher_type}
                      onChange={(e) => patch({ matcher_type: e.target.value as RouteFormState['matcher_type'], matcher_value: '' })}>
                      <option value="port">{t('matcher.port')}</option>
                      <option value="tls_sni" disabled={form.protocol !== 'tcp' || form.direction !== 'forward' || !!form.hops.length || form.targets.length !== 1}>{t('matcher.tls_sni')}</option>
                    </select>
                  </FormField>
                  {form.matcher_type === 'tls_sni' && (
                    <FormField id="wiz-matcher-value" label={t('fields.matcherValue')} error={err('matcher_value')} hint={t('fields.matcherValueHint')}>
                      <input id="wiz-matcher-value" className={inputClass} placeholder="edge.example.org"
                        value={form.matcher_value} onChange={(e) => patch({ matcher_value: e.target.value })} />
                    </FormField>
                  )}
                  <FormField id="wiz-tags" label={t('fields.tags')}>
                    <input id="wiz-tags" className={inputClass} value={form.tags_text} onChange={(e) => patch({ tags_text: e.target.value })} />
                  </FormField>
                  <FormField id="wiz-port-map" label={t('fields.portMapMode')}>
                    <select id="wiz-port-map" className={inputClass} value={form.port_map_mode} onChange={(e) => patch({ port_map_mode: e.target.value as RouteFormState['port_map_mode'] })}>
                      <option value="one_to_one">{t('portMapMode.one_to_one')}</option>
                      <option value="many_to_one">{t('portMapMode.many_to_one')}</option>
                    </select>
                  </FormField>
                  {!isPortal && <>
                    <FormField id="wiz-workspace" hint={t('fields.workspaceHint')} label={t('fields.workspaceId')} error={err('workspace_id')}>
                      <input id="wiz-workspace" className={inputClass} value={form.workspace_id} disabled={isPortal || Boolean(initial || reuseRoute || props.workspaceGuard)}
                        onChange={(e) => patch({ workspace_id: e.target.value })} />
                    </FormField>
                    <FormField id="wiz-external-ref" label={t('fields.externalRef')} hint={!form.external_ref ? clearHint : undefined}>
                      <input id="wiz-external-ref" className={inputClass} value={form.external_ref} onChange={(e) => patch({ external_ref: e.target.value })} />
                    </FormField>
                    <FormField id="wiz-sort" label={t('fields.sortOrder')} error={err('sort_order')}>
                      <input id="wiz-sort" className={inputClass} inputMode="numeric" value={form.sort_order} onChange={(e) => patch({ sort_order: e.target.value })} />
                    </FormField>
                  </>}
                </div>
              </details>
              {memberIngress ? <p className="rt-info">{t('portal.reuse.billing')}</p> :
                <RuleBilling form={form} isPortal={isPortal} initial={initial} free={free} patch={patch}
                  ingressGroup={ingressGroup} allGroups={groups} members={groupMembers}
                  error={err('multiplier_override_text')} />}
              {isPortal && (errors.guard_sni_whitelist_text || errors.guard_sni_blacklist_text) &&
                <p role="alert" tabIndex={-1} className="rt-error">{t('validation.sniAdmin')}</p>}
              {!isPortal ? (
                <AdvancedSection form={form} errors={errors} onPatch={patch} clearHint={clearHint} initial={initial} />
              ) : null}
            </div>
          </details>
          {(slots ?? []).map((Slot, index) => (
            <Slot key={index} ruleDraft={ruleDraft} onPatchDraft={onPatchDraft} />
          ))}
        </fieldset>
        {preview?.draft === form && !issue && !invalidPin && (
          <RouteCheckResult data={preview.data} admin={!isPortal} nodes={nodes} Impact={inventory.pathEditor?.Impact} />
        )}
      </div>
      <footer className="rv-panel-foot rt-rule-actions">
        <button type="button" className="rv-btn mr-auto" disabled={busy} onClick={editor.close}>{t('wizard.cancel')}</button>
        <button type="button" className="rv-btn" data-route-check disabled={busy || checking} aria-busy={checking} onClick={() => onAction('preview')}>
          {checking ? t('check.pending') : t('check.action')}
        </button>
        <button type="button" disabled={busy || checking} aria-busy={busy} className="rv-btn rv-primary" onClick={() => onAction('save')}>
          {busy ? t('wizard.saving') : initial ? t('wizard.save') : t('wizard.submit')}
        </button>
      </footer>
      {showFreeConfirm ? (
        <Panel panel={confirmation} role="alertdialog" icon={TriangleAlert} title={t('confirmFree.title')}>
          <div className="rv-panel-body rt-modal-body">
            <p>{factors.effectiveBps === 0 ? t('confirmFree.body') : t('confirmFree.mayBeFreeBody')}</p>
          </div>
          <footer className="rv-panel-foot">
            <button type="button" className="rv-btn" data-initial-focus onClick={confirmation.close}>{t('confirmFree.cancel')}</button>
            <button type="button" className="rv-btn rv-primary" onClick={() => void runRequest(showFreeConfirm)}>
              {t('confirmFree.confirm')}
            </button>
          </footer>
        </Panel>
      ) : null}
    </Panel>
  );
}
