import { Settings2 } from 'lucide-react';
import { useState, type ComponentProps } from 'react';
import { useTranslation } from 'react-i18next';
import { RouteAdvancedEditors } from '../RouteAdvancedEditors';
import { emptyRouteForm, type RouteFormState } from '../routeForm';

const defaults = emptyRouteForm();
const fields: (keyof RouteFormState)[] = [
  'inbound_proxy_protocol', 'outbound_proxy_protocol', 'trusted_proxies_text',
  'guard_block_port_25', 'guard_block_ssrf_private', 'guard_src_allow_text', 'guard_src_deny_text',
  'guard_require_tls', 'guard_block_plain_http', 'guard_reject_empty_sni', 'guard_allow_http_websocket', 'guard_peek_timeout_ms',
  'guard_max_concurrent_conns', 'guard_max_concurrent_per_ip', 'guard_sni_whitelist_text',
  'guard_sni_blacklist_text', 'guard_block_http_bittorrent',
  'rate_burst_bytes', 'rate_max_conns', 'bandwidth_up_bps', 'bandwidth_down_bps',
  'max_concurrent_conns_override', 'max_concurrent_per_ip_override',
  'cutoff_mode_override', 'tcp_idle_timeout_secs', 'udp_idle_timeout_secs',
  'listen_ip_override', 'egress_bind_ip_override',
  'traffic_limit_bytes', 'traffic_reset_cycle', 'traffic_alert_pct', 'expires_at',
];

export function AdvancedSection(props: ComponentProps<typeof RouteAdvancedEditors>) {
  const { t } = useTranslation('routes');
  // Once mounted, useWizardFocus reveals rejected controls. Recomputing
  // open on each correction would close the section while the user types.
  const [configured] = useState(() => fields.some(key => props.errors[key] || props.form[key] !== defaults[key]));
  return (
    <details className="rt-fold rt-advanced" open={configured || undefined}>
      <summary><Settings2 size={17} aria-hidden />{t('wizard.advanced')}</summary>
      <RouteAdvancedEditors {...props} />
    </details>
  );
}
