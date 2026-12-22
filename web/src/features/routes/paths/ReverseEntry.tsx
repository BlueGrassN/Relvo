import { useTranslation } from 'react-i18next';
import { FormField } from '../RuleField';
import { inputClass } from '../RouteEditors';
import { emptyHop, type RouteFormState } from '../routeForm';
import { ingressNodes, legOptions, nodeLeg, type PathInventory } from './inventory';

export function reverseHop(node = '', scheme = 'tls') {
  // The panel derives the socket and TLS identity from the pinned ingress.
  return { ...emptyHop(), node_id: node, scheme };
}

type Props = {
  inventory: PathInventory;
  form: RouteFormState;
  patch: (value: Partial<RouteFormState>) => void;
  error?: string;
  pinError?: string;
};

export function ReverseEntry({ inventory, form, patch, error, pinError }: Props) {
  const { t } = useTranslation('routes');
  const group = form.ingress_group_id;
  const pin = form.pinned_ingress_node_id;
  const groups = inventory.groups.filter(g => g.role === 'ingress' || g.role === 'hybrid');
  const scheme = form.hops[0]?.scheme ?? 'tls';
  const registered = inventory.transports?.filter(t => t.supportsReverse && (form.protocol !== 'udp' || t.supportsUdp)) ?? [];
  const entries = ingressNodes(inventory, group).filter(n => nodeLeg(n, scheme).automatic);
  const exits = legOptions(inventory, { name: '', group, pin, legs: [nodeLeg()] }, 0);
  const exit = form.hops[0]?.node_id ?? '';
  return (
    <div className="space-y-3">
      {(registered.length > 0 || scheme !== 'tls') && (
        <FormField id="wiz-reverse-transport" label={t('paths:transport')}>
          <select id="wiz-reverse-transport" className={inputClass} value={scheme}
            onChange={e => patch({ pinned_ingress_node_id: '', hops: [reverseHop('', e.target.value)] })}>
            <option value="tls">TLS</option>
            {registered.map(t => <option key={t.scheme} value={t.scheme}>{t.label}</option>)}
            {scheme !== 'tls' && !registered.some(t => t.scheme === scheme) &&
              <option value={scheme} disabled>{scheme}</option>}
          </select>
        </FormField>
      )}
      <div className="grid min-w-0 gap-3 sm:grid-cols-2">
        <FormField id="wiz-ingress" label={t('fields.ingressGroup')} error={error}>
          <select id="wiz-ingress" className={inputClass} value={group}
            onChange={e => patch({ ingress_group_id: e.target.value, pinned_ingress_node_id: '', hops: [reverseHop('', scheme)] })}>
            <option value="">{t('fields.noGroup')}</option>
            {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </FormField>
        <FormField id="wiz-pinned" label={t('fields.reversePublic')} error={pinError} hint={t('fields.reverseListener')}>
          <select id="wiz-pinned" className={inputClass} value={pin} disabled={!group}
            onChange={e => patch({ pinned_ingress_node_id: e.target.value, hops: [reverseHop('', scheme)] })}>
            <option value="">{t('fields.reverseChoose')}</option>
            {entries.map(n => <option key={n.id} value={n.id}>{n.name} · {nodeLeg(n, scheme).endpoint}</option>)}
          </select>
        </FormField>
      </div>
      <FormField id="wiz-reverse-exit" label={t('fields.reverseExit')} hint={t('fields.reverseExitHint')}>
        <select id="wiz-reverse-exit" className={inputClass} value={exit} disabled={!pin}
          onChange={e => patch({ hops: [reverseHop(e.target.value, scheme)] })}>
          <option value="">{t('fields.reverseChoose')}</option>
          {exits.map(n => <option key={n.id} value={n.id}>{n.name} · {t('nodes:status.' + n.status)}</option>)}
        </select>
      </FormField>
    </div>
  );
}
