import { eligible, type PathInventory } from './paths/inventory';
import { TargetFields } from './destinations/TargetFields';
import { useTranslation } from 'react-i18next';
import { FormField } from './RuleField';
import {
  emptyHop,
  emptyTarget,
  MAX_HOPS, NATIVE_TRANSPORTS, nativeTransport, requiresUdpIp, targetPortIssue,
  type HopForm,
  type RouteFormState,
  type TargetForm,
} from './routeForm';
import type { DnsPolicy, NodeResponse } from './routesApi';

export const inputClass = 'rv-field';
export const smallButtonClass = 'rv-btn text-xs';

type Patch = (patch: Partial<RouteFormState>) => void;
type Errs = Record<string, string>;

export function TextListEditor({ id, label, hint, value, error, onChange }: {
  id: string; label: string; hint?: string; value: string; error?: string; onChange: (v: string) => void;
}) {
  return (
    <FormField id={id} label={label} hint={hint} error={error}>
      <textarea id={id} className={inputClass} rows={3} value={value} onChange={(e) => onChange(e.target.value)}
        aria-invalid={error ? true : undefined} />
    </FormField>
  );
}

const DNS_POLICIES: DnsPolicy[] = ['prefer_v4', 'prefer_v6', 'v4_only', 'v6_only'];

export function HopsEditor({ form, nodes, errors, onPatch, inventory, maxHops = MAX_HOPS }: {
  inventory?: PathInventory;
  maxHops?: number;
  form: RouteFormState; nodes: readonly NodeResponse[]; errors: Errs; onPatch: Patch;
}) {
  const { t } = useTranslation('routes');
  const Fields = inventory?.pathEditor?.hop?.Fields;
  const setHop = (index: number, patch: Partial<HopForm>) =>
    onPatch({ hops: form.hops.map((h, i) => (i === index ? { ...h, ...patch } : h)) });
  const addHop = () => { if (form.hops.length < maxHops) onPatch({ hops: [...form.hops, emptyHop()], link_mode: form.hops.length === 0 ? 'single' : 'multi' }); };
  const removeHop = (index: number) => {
    const hops = form.hops.filter((_, i) => i !== index);
    onPatch({ hops, link_mode: hops.length === 0 ? 'direct' : hops.length === 1 ? 'single' : 'multi' });
  };
  const err = (key: string) => (errors[key] ? t(`validation.${errors[key]}`) : undefined);

  return (
    <fieldset className="space-y-3">
      <legend className="text-sm font-medium text-foreground">{t('hops.title')}</legend>
      <p className="text-xs text-muted-foreground">{t('hops.hint', { max: maxHops })}</p>
      {errors.hops ? <p role="alert" className="text-xs text-danger">{t(`validation.${errors.hops}`, { max: maxHops })}</p> : null}
      {form.hops.map((hop, i) => (
        <div key={i} className="rt-inset space-y-3 rv-enter">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-foreground">{t('hops.hopN', { n: i + 1 })}</span>
            <button type="button" className={smallButtonClass} onClick={() => removeHop(i)}>{t('hops.remove')}</button>
          </div>
          {Fields && inventory && <Fields inventory={inventory} form={form} index={i}
            onChange={next => onPatch({ hops: form.hops.map((h, index) => i === index ? next : h) })} />}
          {hop.extension === undefined && <div className="grid gap-3 sm:grid-cols-2">
            <FormField id={`hop-${i}-node`} label={t('hops.node')} error={err(`hops.${i}.node_id`)}>
              <select id={`hop-${i}-node`} className={inputClass} value={hop.node_id}
                onChange={(e) => setHop(i, { node_id: e.target.value, server_name: '' })}>
                <option value="">{t('hops.noNode')}</option>
                {nodes.filter(eligible).map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
              </select>
            </FormField>
            <FormField id={`hop-${i}-scheme`} label={t('hops.scheme')} error={err(`hops.${i}.scheme`)}>
              <select id={`hop-${i}-scheme`} className={inputClass} value={hop.scheme}
                onChange={e => setHop(i, { scheme: e.target.value,
                  ...((hop.scheme === 'cdn_wss' || e.target.value === 'cdn_wss') && { server_name: '' }) })}>
                {!nativeTransport(hop.scheme) && <option disabled value={hop.scheme}>{hop.scheme}</option>}
                {NATIVE_TRANSPORTS.map((s) => <option key={s} value={s}>{t(`scheme.${s}`)}</option>)}
              </select>
            </FormField>
            <FormField id={`hop-${i}-endpoint`} label={t('hops.endpoint')}
              hint={hop.scheme === 'cdn_wss' || hop.scheme === 'wss' ? t('hops.webSocket') : undefined} error={err(`hops.${i}.endpoint`)}>
              <input id={`hop-${i}-endpoint`} className={inputClass} value={hop.endpoint}
                onChange={(e) => setHop(i, { endpoint: e.target.value })} placeholder="host:port" />
            </FormField>
            <FormField id={`hop-${i}-via`} label={t('hops.viaEndpoint')} hint={t('hops.viaEndpointHint')} error={err(`hops.${i}.via_endpoint`)}>
              <input id={`hop-${i}-via`} className={inputClass} value={hop.via_endpoint}
                onChange={(e) => setHop(i, { via_endpoint: e.target.value })} placeholder="host:port" />
            </FormField>
            <FormField id={`hop-${i}-sni`} label={t('hops.serverName')} hint={t(hop.scheme === 'cdn_wss' ? 'hops.edgeNameHint' : 'hops.serverNameHint')}>
              <input id={`hop-${i}-sni`} className={inputClass} value={hop.server_name}
                onChange={(e) => setHop(i, { server_name: e.target.value })} />
            </FormField>
            <FormField id={`hop-${i}-spki`} label={t('hops.pinnedSpki')} error={err(`hops.${i}.pinned_spki_sha256`)}>
              <input id={`hop-${i}-spki`} className={inputClass} value={hop.pinned_spki_sha256}
                onChange={(e) => setHop(i, { pinned_spki_sha256: e.target.value })} placeholder="64 hex" />
            </FormField>
          </div>}
        </div>
      ))}
      <button type="button" className={smallButtonClass} disabled={form.hops.length >= maxHops} onClick={addHop}>
        {t('hops.add')}
      </button>
    </fieldset>
  );
}

export function TargetsEditor({ form, errors, onPatch, onPasteRows }: {
  form: RouteFormState; errors: Errs; onPatch: (patch: { targets: TargetForm[] }) => void;
  onPasteRows?: (text: string) => void;
}) {
  const { t } = useTranslation('routes');
  const ipOnly = requiresUdpIp(form);
  const portError = (target: TargetForm, index: number) => {
    const issue = errors[`targets.${index}.port`] && targetPortIssue(target.port, form);
    return issue ? t('validation.' + issue) : undefined;
  };
  const setTarget = (index: number, patch: Partial<TargetForm>) =>
    onPatch({ targets: form.targets.map((tg, i) => (i === index ? { ...tg, ...patch } : tg)) });
  const err = (key: string) => (errors[key] ? t(`validation.${errors[key]}`) : undefined);
  return (
    <fieldset className="space-y-3">
      <legend className="text-sm font-medium text-foreground">{t('targets.title')}</legend>
      <p className="text-xs text-muted-foreground">{t(ipOnly ? 'validation.udpIp' : 'targets.hint')}</p>
      {errors.targets ? <p role="alert" className="text-xs text-danger">{t(`validation.${errors.targets}`)}</p> : null}
      {form.targets.map((target, i) => (
        <div key={i} className="rt-inset rt-targets">
          <TargetFields ipOnly={ipOnly} onPasteRows={onPasteRows} preserveOnPasteError={!!onPasteRows} id={`target-${i}`} target={target} onChange={patch => setTarget(i, patch)}
            hostError={err(`targets.${i}.host`)} portError={portError(target, i)} />
          <details className="col-span-full" open={target.allow_private_lan || target.weight !== '1' || target.dns_policy !== '' || form.targets.length > 1 || undefined}>
            <summary className="cursor-pointer text-sm">{t('targets.advanced')}</summary>
            <div className="grid gap-3 pt-3 sm:grid-cols-2">
              <FormField id={`target-${i}-weight`} label={t('targets.weight')} error={err(`targets.${i}.weight`)}>
                <input id={`target-${i}-weight`} className={inputClass} inputMode="numeric" value={target.weight}
                  onChange={(e) => setTarget(i, { weight: e.target.value })} />
              </FormField>
              <FormField id={`target-${i}-dns`} label={t('targets.dnsPolicy')}>
                <select id={`target-${i}-dns`} className={inputClass} value={target.dns_policy}
                  onChange={(e) => setTarget(i, { dns_policy: e.target.value as TargetForm['dns_policy'] })}>
                  <option value="">{t('targets.inheritDns', { policy: t(`dnsPolicy.${form.dns_policy}`) })}</option>
                  {DNS_POLICIES.map((d) => <option key={d} value={d}>{t(`dnsPolicy.${d}`)}</option>)}
                </select>
              </FormField>
              <div className="col-span-full flex items-center justify-between gap-2">
                <label className="flex items-center gap-2 text-sm min-h-10 cursor-pointer">
                  <input type="checkbox" checked={target.allow_private_lan}
                    onChange={(e) => setTarget(i, { allow_private_lan: e.target.checked })} className="h-4 w-4 accent-primary" />
                  {t('targets.allowPrivateLan')}
                </label>
                {form.targets.length > 1 ? <button type="button" className="rv-btn rv-danger text-xs"
                  onClick={() => onPatch({ targets: form.targets.filter((_, j) => j !== i) })}>{t('targets.remove')}</button> : null}
              </div>
            </div>
          </details>
        </div>
      ))}
      {form.targets.length < 1 ? (
        <button type="button" className={smallButtonClass}
          onClick={() => onPatch({ targets: [...form.targets, emptyTarget()] })}>{t('targets.add')}</button>
      ) : null}
    </fieldset>
  );
}
