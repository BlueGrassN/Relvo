import { useWatch, type UseFormReturn } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { useMemo } from 'react';
import { useRouteTransports, type RouteTransport } from '../../app/plugins';
import { FormField } from '../../components/shared/FormField';
import { CopyListener } from './ListenerGuide';
import type { NodeFormValues } from './schemas';
import { listenerConfig } from './transport';

const wss: RouteTransport = { scheme: 'wss', label: 'WSS', carrier: 'TCP', supportsUdp: true };

export function useListenerTransports() {
  const extensions = useRouteTransports();
  return useMemo(() => [wss, ...extensions], [extensions]);
}

export function TransportFields({ form, transports, pending }: {
  form: UseFormReturn<NodeFormValues>;
  transports: readonly RouteTransport[];
  pending: boolean;
}) {
  const { t } = useTranslation('nodes');
  const { register, control, formState: { errors } } = form;
  const [ports, addr] = useWatch({ control, name: ['listenerPorts', 'tunnelAddr'] });
  const snippet = listenerConfig(addr.trim(), ports);
  return <details className="net-listener space-y-2" open={errors.listenerPorts ? true : undefined}>
    <summary className="cursor-pointer font-medium text-primary">{t('setup.extra')}</summary>
    <p>{t('setup.extraHint')}</p>
    <fieldset disabled={pending} className="grid gap-2 sm:grid-cols-2">
      {transports.map(({ scheme, label, carrier }) =>
        <FormField key={scheme} id={'listener-' + scheme} label={label + ' · ' + carrier}
          error={errors.listenerPorts?.[scheme]?.message}>
          <input id={'listener-' + scheme} className="rv-field font-mono" autoComplete="off"
            inputMode="numeric" maxLength={5} placeholder={t('setup.optionalPort')}
            aria-invalid={errors.listenerPorts?.[scheme] ? true : undefined}
            {...register(`listenerPorts.${scheme}`)} />
        </FormField>)}
    </fieldset>
    {snippet && <>
      <p>{t('setup.instructions')}</p>
      <CopyListener key={snippet} snippet={snippet} />
    </>}
  </details>;
}
