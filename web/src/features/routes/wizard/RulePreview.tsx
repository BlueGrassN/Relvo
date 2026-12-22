import { ArrowRight, Gauge, Waypoints } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatHostPort } from '../../../lib/hostPort';
import { destinationHost, destinationPort } from '../destinations/parse';
import { formatRuleRate, hasRateLimit } from '../limits/rates';
import type { RouteResponse } from '../routesApi';
import type { PathInventory } from '../paths';
import type { RouteFormState } from '../routeForm';

interface PreviewProps {
  form: RouteFormState;
  initial?: RouteResponse | null;
  inventory: PathInventory;
}

export function RulePreview({ form, initial, inventory }: PreviewProps) {
  const { t } = useTranslation('routes');
  // An empty override on update leaves the stored direction unchanged.
  const up = form.bandwidth_up_bps.trim() || undefined;
  const down = form.bandwidth_down_bps.trim() || undefined;
  const speed = formatRuleRate(form.default_rate_bps, up, down, t('limits:unlimited'));
  const firstLimit = initial && initial.protocol !== 'udp' && form.protocol !== 'udp'
    && !hasRateLimit(initial.rate_limit?.default_rate_bps, initial.bandwidth_up_bps, initial.bandwidth_down_bps)
    && hasRateLimit(form.default_rate_bps, up, down);
  const node = (id: string) => inventory.nodes.find(n => n.id === id)?.name;
  const group = inventory.groups.find(g => g.id === form.ingress_group_id)?.name;
  const pin = form.pinned_ingress_node_id && (node(form.pinned_ingress_node_id) ?? t('fields.retainedNode'));
  const entry = pin || group || t(initial || form.ingress_group_id ? 'fields.retainedGroup' : 'wizard.pendingEntry');
  const editor = inventory.pathEditor;
  const Preview = editor && form.hops.some(h => h.scheme === editor.scheme) ? editor.Preview : null;
  const start = form.listen_port_start.trim();
  const end = form.listen_port_end.trim();
  const ports = form.port_mode === 'auto' ? t('wizard.auto') : end && end !== start ? start + '–' + end : start;
  const destinations = form.targets.map(target => {
    const host = destinationHost(target.host);
    const port = destinationPort(target.port);
    return host && port ? formatHostPort(host, Number(port)) : t('wizard.pending');
  });
  return (
    <section className="rt-review" aria-label={t('wizard.review')}>
      <ol aria-label={t('wizard.review')}>
        <li><Waypoints aria-hidden /><div><small>{t('wizard.entryLabel')}</small><bdi>{entry}</bdi></div></li>
        {Preview ? <Preview names={form.hops.map(hop => node(hop.node_id))} /> : form.hops.map((hop, i) => (
          <li key={i}><ArrowRight aria-hidden /><div>
            <small>{t(i === form.hops.length - 1 ? 'wizard.exitLabel' : 'wizard.relayLabel')}</small>
            <bdi>{(hop.extension === undefined ? node(hop.node_id) :
              inventory.groups.find(g => g.id === editor?.hop?.group(hop.extension))?.name)
              || t('hops.hopN', { n: i + 1 })}</bdi>
          </div></li>
        ))}
        <li className="min-w-0"><ArrowRight aria-hidden />
          <div className="min-w-0 break-all">
            <small>{t('targets.title')}</small>
            {destinations.map((destination, index) => (
              <bdi className="block" key={index}>{destinations.length > 1 ? (index + 1) + '. ' : ''}{destination}</bdi>
            ))}
          </div>
        </li>
      </ol>
      <p>
        <span>{t('protocol.' + form.protocol)} · {ports}</span>
        <span><Gauge aria-hidden />{speed}</span>
      </p>
      {firstLimit && <div className="text-xs text-muted-foreground" role="status">{t('fields.rateReconnect')}</div>}
    </section>
  );
}
