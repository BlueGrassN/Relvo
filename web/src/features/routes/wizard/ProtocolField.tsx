import { useTranslation } from 'react-i18next';
import { inputClass } from '../RouteEditors';
import { FormField } from '../RuleField';
import { udpHopsSupported, type RouteFormState } from '../routeForm';
import type { RouteResponse } from '../routesApi';

interface Props {
  form: RouteFormState;
  initial?: RouteResponse | null;
  allowUdp?: boolean;
  onPatch: (patch: Partial<RouteFormState>) => void;
}

export function ProtocolField({ form, initial, allowUdp, onPatch }: Props) {
  const { t } = useTranslation('routes');
  const tunnel = form.hops.length > 0;
  const supported = !tunnel || udpHopsSupported(form, initial);
  const hint = tunnel && allowUdp !== false ? t(supported ? 'protocol.tunnel' : 'protocol.tcpOnly') : undefined;
  return (
    <FormField id="wiz-protocol" label={t('fields.protocol')} hint={hint}>
      <select id="wiz-protocol" className={inputClass} value={form.protocol}
        onChange={e => onPatch({ protocol: e.target.value as RouteFormState['protocol'] })}>
        <option value="tcp">{t('protocol.tcp')}</option>
        <option disabled={allowUdp === false || !supported} value="udp">{t('protocol.udp')}</option>
        <option disabled={allowUdp === false || tunnel} value="tcp_udp">{t('protocol.tcp_udp')}</option>
      </select>
    </FormField>
  );
}
