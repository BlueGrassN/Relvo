import type { ReactNode } from 'react';
import type { RouteTransport } from '../../app/plugins';
import { useListenerTransports } from './transportFields';
import { editablePorts } from './transport';
import { TransportFields } from './transportFields';
import { Cable, Globe, ShieldCheck, SlidersHorizontal } from 'lucide-react';
import { useWatch, type UseFormReturn } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { FormField } from '../../components/shared/FormField';
import { NetworkSection, showDetails } from './NetworkSection';
import { isSingleObjectTunnel, summarizeTunnelEndpoint } from './builders';
import { managedEndpoint, type ConnectionMode } from './managed';
import type { NodeResponse } from './dto';
import type { NodeFormValues } from './schemas';
import { ListenerGuide } from './ListenerGuide';
import { canSuggestPublic } from './publicSuggestion';

const field = 'rv-field font-mono';
const icons = { managed: ShieldCheck, manual: SlidersHorizontal, direct: Cable };

export function nodeModes(node: NodeResponse | null, transports: readonly RouteTransport[] = []): ConnectionMode[] {
  if (!node) return ['managed', 'manual', 'direct'];
  if (managedEndpoint(node.tunnel_endpoint)) return ['managed'];
  if (editablePorts(node.tunnel_endpoint, transports)) return ['manual'];
  const manual = isSingleObjectTunnel(node.tunnel_endpoint);
  if (node.tunnel_endpoint !== null && !manual) return [];
  const modes: ConnectionMode[] = ['manual'];
  if (node.origin === 'local' && !node.peer_grant_id) modes.unshift('managed');
  if (!manual) modes.push('direct');
  return modes;
}

export function NodeConnection({ node, form, pending, children }: {
  children: ReactNode;
  node: NodeResponse | null;
  form: UseFormReturn<NodeFormValues>;
  pending: boolean;
}) {
  const { t } = useTranslation('nodes');
  const { register, control, formState: { errors } } = form;
  const mode = useWatch({ control, name: 'connectionMode' });
  const [address, clients] = useWatch({ control, name: ['tunnelAddr', 'publicAddrs'] });
  const transports = useListenerTransports();
  const modes = nodeModes(node, transports);
  const managed = managedEndpoint(node?.tunnel_endpoint);
  const manual = mode === 'manual';
  const invalid = (key: keyof NodeFormValues, id: string) => ({
    'aria-invalid': errors[key] ? true : undefined,
    'aria-describedby': id + (errors[key] ? '-error' : '-hint'),
  });

  const modePicker = <>
    {modes.length > 1 && (
      <fieldset disabled={pending}>
        <legend className="rv-label mb-2">{t('setup.mode')}</legend>
        <div className="net-modes">
          {modes.map(value => {
            const Icon = icons[value];
            return <label key={value}>
              <input type="radio" value={value} {...register('connectionMode')} className="sr-only" />
              <Icon size={16} aria-hidden />{t('setup.' + value)}
            </label>;
          })}
        </div>
      </fieldset>
    )}
  </>;

  const advanced = <>
    {!node && modePicker}
    {manual && modes.length > 0 && transports.length > 0 && (!node || (node.origin === 'local' && !node.peer_grant_id))
      && <TransportFields form={form} transports={transports} pending={pending} />}
    <NetworkSection icon={Globe} title={t('editor.ports')}>
      <FormField id="node-public" hint={t('hints.public')} label={t('fields.publicAddrs')} error={errors.publicAddrs?.message}>
        <textarea id="node-public" {...register('publicAddrs')} rows={1} placeholder="edge.example.com"
          disabled={pending} className={field} {...invalid('publicAddrs', 'node-public')} />
      </FormField>
      <FormField id="node-listen" hint={t('hints.listen')} label={t('fields.listenIps')} error={errors.listenIps?.message}>
        <textarea id="node-listen" {...register('listenIps')} rows={1} placeholder="10.0.0.8"
          disabled={pending} className={field} {...invalid('listenIps', 'node-listen')} />
      </FormField>
      <FormField id="node-pool" label={t('fields.portPool')} error={errors.portPoolSpec?.message} hint={t('hints.portPool')}>
        <input id="node-pool" {...register('portPoolSpec')} disabled={pending} className={field}
          placeholder="20000-20999,22100,23000-23999" {...invalid('portPoolSpec', 'node-pool')} />
      </FormField>
      <FormField id="node-reserved" label={t('fields.reservedPorts')} error={errors.reservedPorts?.message} hint={t('hints.reservedPorts')}>
        <input id="node-reserved" {...register('reservedPorts')} disabled={pending} className={field}
          {...invalid('reservedPorts', 'node-reserved')} />
      </FormField>
    </NetworkSection>
    <NetworkSection icon={ShieldCheck} title={t('editor.tunnel')}>
      <FormField id="node-nat" label={t('fields.natPortMap')} error={errors.natPortMap?.message}
        hint={t(mode === 'managed' ? 'setup.natHint' : 'hints.natPortMap')}>
        <textarea id="node-nat" {...register('natPortMap')} rows={3} disabled={pending} className={field}
          {...invalid('natPortMap', 'node-nat')} />
      </FormField>
      <FormField id="node-pubkey" label={t('fields.pubkey')} error={errors.ed25519Pubkey?.message} hint={t('hints.pubkey')}>
        <input id="node-pubkey" {...register('ed25519Pubkey')} disabled={pending} className={field}
          {...invalid('ed25519Pubkey', 'node-pubkey')} />
      </FormField>
    </NetworkSection>
    {children}
  </>;

  return <>
    {node && modePicker}
    {!modes.length ? <div className="net-note">
      <bdi className="font-mono">{summarizeTunnelEndpoint(node?.tunnel_endpoint)}</bdi>
      <p>{t('hints.tunnelPreserved')}</p>
    </div> : mode !== 'direct' && (
      <div className={manual ? 'grid gap-3 sm:grid-cols-[1fr_8rem] rv-enter' : 'rv-enter'}>
        <FormField id="node-tunnel-addr" label={t('fields.tunnelAddr')} error={errors.tunnelAddr?.message}
          hint={t(manual ? 'hints.tunnel' : 'setup.addressHint')}>
          <input id="node-tunnel-addr" placeholder="edge.example.com" {...register('tunnelAddr')}
            autoCapitalize="none" autoCorrect="off" spellCheck={false} disabled={pending}
            className={field} {...invalid('tunnelAddr', 'node-tunnel-addr')} />
        </FormField>
        {manual && <FormField id="node-tunnel-port" label={t('fields.tunnelPort')} error={errors.tunnelPort?.message}>
          <input id="node-tunnel-port" placeholder="8443" {...register('tunnelPort')} inputMode="numeric"
            disabled={pending} className={field} aria-invalid={errors.tunnelPort ? true : undefined}
            aria-describedby={errors.tunnelPort ? 'node-tunnel-port-error' : undefined} />
        </FormField>}
      </div>
    )}
    {modes.length > 0 && mode !== 'direct' && <div className="net-client-option">
      {!clients.trim() && !form.formState.defaultValues?.publicAddrs ? (
        <button type="button" disabled={pending || !canSuggestPublic(address)} id="node-share-address"
          onClick={() => {
            if (!form.getValues('publicAddrs').trim() && canSuggestPublic(address)) {
              form.setValue('publicAddrs', address.trim(), { shouldDirty: true, shouldValidate: true });
            }
          }}><Globe size={14} aria-hidden />{t('setup.usePublic')}</button>
      ) : <span>{t('setup.clients')} <bdi>{clients.trim().split('\n')[0] || '—'}</bdi></span>}
      <button type="button" disabled={pending} onClick={() => {
        const field = document.getElementById('node-public');
        if (field) showDetails(field);
        field?.focus();
      }}>{t('setup.separate')}</button>
    </div>}
    {managed ? <ListenerGuide endpoint={managed} existing /> : modes.length > 0 && (
      <div key={mode} className="net-mode-hint">
        <p>{t(mode === 'managed' ? node ? 'setup.addManaged' : 'setup.autoHint'
          : manual ? 'setup.manualHint' : 'setup.directHint')}</p>
      </div>
    )}
    {node ? advanced : (
      <NetworkSection icon={SlidersHorizontal} title={t('editor.advanced')}>
        {advanced}
      </NetworkSection>
    )}
  </>;
}
