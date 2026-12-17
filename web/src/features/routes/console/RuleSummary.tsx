import { Link, useInRouterContext } from 'react-router';
import { Copy, Gauge } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { formatHostPort } from '../../../lib/hostPort';
import { formatRuleRate } from '../limits/rates';
import type { NodeGroupResponse, NodeResponse, RouteResponse } from '../routesApi';
import { clientAddress } from './routing';

interface SummaryProps {
  rule: RouteResponse;
  nodes: NodeResponse[];
  groups: readonly NodeGroupResponse[];
}

export function RuleAddress({ rule, groups, nodes, onCopy }: SummaryProps & { onCopy: (text: string) => void }) {
  const { t } = useTranslation('routes');
  const address = clientAddress(rule, groups, nodes);
  const port = rule.listen_port_start;
  const range = rule.listen_port_end > port ? '–' + rule.listen_port_end : '';
  // The last separator is the port boundary for both DNS and bracketed IPv6.
  const separator = address?.lastIndexOf(':') ?? -1;
  return (
    <span className="rt-endpoint">
      <code title={!address ? t('drawer.noAddress') : undefined}>
        {address ? <>{address.slice(0, separator)}<wbr /><span>{address.slice(separator)}{range}</span></>
          : <>{port > 0 ? port : t('portMode.auto')}{range}</>}
      </code>
      {address && <button type="button" title={t('actions.copyAddress') + ' · ' + address}
        aria-label={t('actions.copyAddress')} className="rv-icon-btn" onClick={() => onCopy(address)}><Copy aria-hidden /></button>}
    </span>
  );
}

export function AddressSetup({ rule }: { rule: RouteResponse }) {
  const { t } = useTranslation('routes');
  const routed = useInRouterContext();
  const pin = rule.pinned_ingress_node_id;
  return (
    <p className="text-xs text-muted-foreground">
      {t('drawer.noAddress')} {routed && <Link className="text-primary underline"
        to={pin ? '/nodes?edit=' + encodeURIComponent(pin) : '/nodes?tab=groups'}>{t('drawer.setAddress')}</Link>}
    </p>
  );
}

export function RuleSpeed({ rule }: { rule: RouteResponse }) {
  const { t } = useTranslation('console');
  const rate = formatRuleRate(rule.rate_limit?.default_rate_bps, rule.bandwidth_up_bps, rule.bandwidth_down_bps, t('limits:unlimited'));
  return (
    <span className="rt-rule-speed" title={t('speedHint')}>
      <Gauge aria-hidden size={14} /><span className="sr-only">{t('speed')} </span>{rate}
    </span>
  );
}

export function RulePath({ rule, nodes, groups, detail }: SummaryProps & { detail?: boolean }) {
  const { t } = useTranslation('console');
  const hops = [...(rule.hops ?? [])].sort((a, b) => a.hop_index - b.hop_index);
  const nodeName = (id?: string) => nodes.find(node => node.id === id)?.name;
  const entry = rule.pinned_ingress_node_id
    ? nodeName(rule.pinned_ingress_node_id) || rule.pinned_ingress_node_id.slice(0, 8)
    : groups.find(g => g.id === rule.ingress_group_id)?.name;
  const targets = rule.targets.map(target => formatHostPort(target.host, target.port));
  const route = hops.map(hop => nodeName(hop.node_id) || hop.endpoint || hop.node_id.slice(0, 8));
  const weighted = hops[0]?.scheme === 'weighted_tls';
  const exit = weighted ? route.splice(0).join(' / ') : route.pop();
  const exitLabel = t(weighted ? 'paths:weightedExits' : 'exit');
  const namedExit = exit?.toLowerCase().includes(exitLabel.toLowerCase());
  return (
    <div className="rt-rule-path">
      {!detail && <bdi className="font-mono text-foreground">{targets.join(', ') || '—'}</bdi>}
      <span>
        {entry && <><bdi>{entry}</bdi> → </>}
        {route.map((label, index) => <span key={index}><bdi>{label}</bdi> → </span>)}
        {exit ? <>{!namedExit && <span>{exitLabel} </span>}<bdi className="text-foreground">{exit}</bdi></> : t('direct')}
      </span>
    </div>
  );
}
