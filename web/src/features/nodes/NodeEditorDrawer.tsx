import { type RouteTransport, useRouteTransports } from '../../app/plugins';
import { editablePorts } from './transport';
import { CalendarClock, Gauge, Server } from 'lucide-react';
import { SetupSteps } from './NetworkTools';
import { NetworkSection, useFormIssue } from './NetworkSection';
import { NodeConnection, nodeModes } from './NodeConnection';
import { managedEndpoint } from './managed';
import { Panel, usePanel } from '../../components/shared/Panel';
import { zodResolver } from '@hookform/resolvers/zod';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useMemo } from 'react';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { FormField } from '../../components/shared/FormField';
import {
  buildNodeCreate,
  buildNodeUpdate,
  isSingleObjectTunnel,
  nodeErrorKey,
  serverFieldOf,
  stringArrayValue,
  tunnelParts,
  updateNode,
  createNode,
  type NodeResponse,
} from './api';
import {
  NODE_BILLING_DIRECTIONS,
  OVER_LIMIT_ACTIONS,
  nodeFormSchema,
  type NodeFormValues,
} from './schemas';

/** Backend `params.field` → form field name. */
const FIELD_MAP: Record<string, keyof NodeFormValues> = {
  name: 'name',
  listen_ips: 'listenIps',
  public_addrs: 'publicAddrs',
  tunnel_endpoint: 'tunnelAddr',
  nat_port_map: 'natPortMap',
  port_pool_spec: 'portPoolSpec',
  reserved_ports: 'reservedPorts',
  ed25519_pubkey: 'ed25519Pubkey',
  monthly_traffic_limit_bytes: 'monthlyLimit',
  billing_reset_day: 'billingResetDay',
  billing_timezone: 'billingTimezone',
  node_billing_direction: 'nodeBillingDirection',
  over_limit_action: 'overLimitAction',
  provider: 'provider',
  expires_at: 'expiresAt',
  max_offline_secs: 'maxOfflineSecs',
};

export function nodeDefaults(node: NodeResponse | null, transports: readonly RouteTransport[] = []): NodeFormValues {
  if (!node) {
    return {
      connectionMode: 'managed',
      name: '',
      listenIps: '',
      publicAddrs: '',
      tunnelAddr: '',
      tunnelPort: '',
      natPortMap: '',
      portPoolSpec: '',
      reservedPorts: '',
      ed25519Pubkey: '',
      monthlyLimit: '',
      billingResetDay: '1',
      billingTimezone: 'UTC',
      nodeBillingDirection: 'nic_tx_only',
      overLimitAction: 'alert',
      provider: '',
      expiresAt: '',
      maxOfflineSecs: '',
    };
  }
  const tunnel = tunnelParts(node.tunnel_endpoint);
  return {
    connectionMode: managedEndpoint(node.tunnel_endpoint) ? 'managed'
      : node.tunnel_endpoint === null ? 'direct' : 'manual',
    name: node.name,
    listenIps: stringArrayValue(node.listen_ips).join('\n'),
    publicAddrs: stringArrayValue(node.public_addrs).join('\n'),
    tunnelAddr: tunnel.addr,
    tunnelPort: tunnel.port,
    listenerPorts: editablePorts(node.tunnel_endpoint, transports),
    natPortMap: node.nat_port_map ? JSON.stringify(node.nat_port_map, null, 2) : '',
    portPoolSpec: node.port_pool_spec,
    reservedPorts: node.reserved_ports,
    ed25519Pubkey: node.ed25519_pubkey,
    monthlyLimit:
      node.monthly_traffic_limit_bytes === null || node.monthly_traffic_limit_bytes === undefined
        ? ''
        : String(node.monthly_traffic_limit_bytes),
    billingResetDay: String(node.billing_reset_day),
    billingTimezone: node.billing_timezone,
    nodeBillingDirection: node.node_billing_direction,
    overLimitAction: node.over_limit_action,
    provider: node.provider ?? '',
    expiresAt: node.expires_at ? toLocalInput(node.expires_at) : '',
    maxOfflineSecs:
      node.max_offline_secs === null || node.max_offline_secs === undefined
        ? ''
        : String(node.max_offline_secs),
  };
}

function toLocalInput(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

const inputClass = 'rv-field';
const monoClass = `${inputClass} font-mono`;

export function NodeEditorDrawer({
  node,
  onClose,
  onCreated,
  onConfigured,
  setup = false,
}: {
  node: NodeResponse | null;
  onClose: () => void;
  onCreated: (node: NodeResponse) => void;
  onConfigured: (node: NodeResponse) => void;
  setup?: boolean;
}) {
  const { t } = useTranslation('nodes');
  const { t: tCommon } = useTranslation('common');
  const queryClient = useQueryClient();
  const { formRef, reveal } = useFormIssue();
  const transports = useRouteTransports();
  const tunnelEditable = nodeModes(node, transports).length > 0;
  const defaults = nodeDefaults(node, transports);
  if (setup && node?.tunnel_endpoint === null && nodeModes(node).includes('managed')) defaults.connectionMode = 'managed';
  const schema = useMemo(
    () =>
      nodeFormSchema((key) => t(key), {
        mode: node ? 'edit' : 'create',
        tunnelEditable,
        transports,
        hasTunnel: node != null && isSingleObjectTunnel(node.tunnel_endpoint),
      }),
    [t, node, tunnelEditable, transports],
  );

  const panel = usePanel(onClose);
  const form = useForm<NodeFormValues>({
    resolver: zodResolver(schema),
    defaultValues: defaults,
    mode: 'onSubmit',
    shouldFocusError: false,
  });
  const {
    register,
    handleSubmit,
    setError,
    formState: { errors },
  } = form;

  const mutation = useMutation({
    mutationFn: (values: NodeFormValues) => {
      if (!node) return createNode(buildNodeCreate(values));
      const update = buildNodeUpdate(values, node.tunnel_endpoint,
        form.getFieldState('tunnelAddr').isDirty || form.getFieldState('tunnelPort').isDirty, transports);
      if (!form.getFieldState('expiresAt').isDirty) delete update.expires_at;
      if (!form.getFieldState('ed25519Pubkey').isDirty) delete update.ed25519_pubkey;
      return updateNode(node.id, update);
    },
    onSuccess: (saved) => {
      void queryClient.invalidateQueries({ queryKey: ['nodes'] });
      void queryClient.invalidateQueries({ queryKey: ['node-groups'] });
      panel.finish(() => {
        onClose();
        if (!node) onCreated(saved);
        else if (form.getValues('connectionMode') === 'managed'
          && (setup || managedEndpoint(node.tunnel_endpoint)?.addr !== managedEndpoint(saved.tunnel_endpoint)?.addr)) {
          onConfigured(saved);
        }
      });
    },
    onError: (error) => {
      reveal();
      const field = serverFieldOf(error);
      const mapped = field ? FIELD_MAP[field] : undefined;
      if (mapped) {
        const key = mapped === 'natPortMap' && form.getValues('connectionMode') === 'managed'
          ? 'setup.natError' : nodeErrorKey(error);
        setError(mapped, { type: 'server', message: t(key) });
      }
    },
  });

  const submit = handleSubmit((values) => mutation.mutate(values), reveal);

  return (
    <Panel panel={panel} icon={Server} busy={mutation.isPending}
      title={node ? t('editor.editTitle') : t('editor.createTitle')} subtitle={node?.name}>
      <form ref={formRef} id="node-editor" onSubmit={(event) => void submit(event)} noValidate className="rv-panel-body space-y-5">
        {!node && <SetupSteps step={1} />}
        <FormField id="node-name" label={t('fields.name')} error={errors.name?.message}>
          <input id="node-name" placeholder={t('hints.name')} data-initial-focus {...register('name')} disabled={mutation.isPending} className={inputClass} aria-invalid={errors.name ? true : undefined} />
        </FormField>

        <NodeConnection node={node} form={form} pending={mutation.isPending}>
          <NetworkSection icon={Gauge} title={t('editor.billing')}>
            <FormField id="node-direction" label={t('billing.directionLabel')} error={errors.nodeBillingDirection?.message}>
              <select id="node-direction" {...register('nodeBillingDirection')} disabled={mutation.isPending} className={inputClass}>
                {NODE_BILLING_DIRECTIONS.map((value) => (
                  <option key={value} value={value}>{t(`billing.direction.${value}`)}</option>
                ))}
              </select>
            </FormField>
            <FormField id="node-limit" hint={t('billing.limitHint')} label={t('billing.limit')} error={errors.monthlyLimit?.message}>
              <input id="node-limit" {...register('monthlyLimit')} inputMode="numeric" disabled={mutation.isPending} className={monoClass} aria-invalid={errors.monthlyLimit ? true : undefined} />
            </FormField>
            <div className="grid gap-4 sm:grid-cols-2">
              <FormField id="node-reset" label={t('billing.resetDay')} error={errors.billingResetDay?.message}>
                <input id="node-reset" {...register('billingResetDay')} inputMode="numeric" disabled={mutation.isPending} className={monoClass} aria-invalid={errors.billingResetDay ? true : undefined} />
              </FormField>
              <FormField id="node-tz" label={t('billing.timezone')} error={errors.billingTimezone?.message} hint={t('hints.billingTimezone')}>
                <input id="node-tz" {...register('billingTimezone')} disabled={mutation.isPending} className={monoClass} aria-invalid={errors.billingTimezone ? true : undefined} />
              </FormField>
            </div>
            <FormField id="node-overlimit" label={t('overLimit.label')} error={errors.overLimitAction?.message}>
              <select id="node-overlimit" {...register('overLimitAction')} disabled={mutation.isPending} className={inputClass}>
                {OVER_LIMIT_ACTIONS.map((value) => (
                  <option key={value} value={value}>{t(`overLimit.${value}`)}</option>
                ))}
              </select>
            </FormField>
            <p className="text-xs text-muted-foreground">{t('billing.resetHint')}</p>
          </NetworkSection>
          <NetworkSection icon={CalendarClock} title={t('editor.service')}>
            <div className="grid gap-4 sm:grid-cols-[1fr_1.3fr]">
              <FormField id="node-provider" label={t('fields.provider')} error={errors.provider?.message}>
                <input id="node-provider" {...register('provider')} disabled={mutation.isPending} className={inputClass} />
              </FormField>
              <FormField id="node-expires" label={t('fields.expiresAt')} error={errors.expiresAt?.message}>
                <input id="node-expires" type="datetime-local" {...register('expiresAt')} disabled={mutation.isPending} className={inputClass} aria-invalid={errors.expiresAt ? true : undefined} />
              </FormField>
            </div>

            <FormField id="node-offline" label={t('fields.maxOfflineSecs')} error={errors.maxOfflineSecs?.message}>
              <input id="node-offline" {...register('maxOfflineSecs')} inputMode="numeric" disabled={mutation.isPending} className={monoClass} aria-invalid={errors.maxOfflineSecs ? true : undefined} />
            </FormField>
          </NetworkSection>
        </NodeConnection>
        {mutation.isError && !Object.values(errors).some((e) => e?.type === 'server') ? (
          <p role="alert" className="text-sm text-danger">{t(nodeErrorKey(mutation.error))}</p>
        ) : null}
      </form>
      <footer className="rv-panel-foot">
        <button
          type="button"
          onClick={panel.close}
          disabled={mutation.isPending}
          className="rv-btn"
        >
          {tCommon('actions.cancel')}
        </button>
        <button
          form="node-editor" type="submit"
          disabled={mutation.isPending}
          className="rv-btn rv-primary"
        >
          {t(node ? 'actions.save' : 'actions.createNext')}
        </button>
      </footer>
    </Panel>
  );
}
