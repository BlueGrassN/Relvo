import { Gauge, Network, ShieldCheck, Timer } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { INBOUND_PP, OUTBOUND_PP } from './proxyProtocol';
import { FormField } from './RuleField';
import type { RouteFormState } from './routeForm';
import { inputClass, TextListEditor } from './RouteEditors';
import type { CutoffMode, OutboundProxyProto, ProxyProtoMode, ResetCycle, RouteResponse } from './routesApi';

type Patch = (patch: Partial<RouteFormState>) => void;
type Errs = Record<string, string>;

function NumField({ id, label, value, error, hint, onChange }: {
  id: string; label: string; value: string; error?: string; hint?: string; onChange: (v: string) => void;
}) {
  return (
    <FormField id={id} label={label} hint={hint} error={error}>
      <input id={id} className={inputClass} inputMode="numeric" value={value}
        aria-invalid={error ? true : undefined} onChange={(e) => onChange(e.target.value)} />
    </FormField>
  );
}
function CheckField({ id, label, checked, onChange }: { id: string; label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label htmlFor={id} className="flex items-center gap-2 text-sm text-foreground min-h-10 cursor-pointer">
      <input id={id} type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="h-4 w-4 accent-primary" />
      {label}
    </label>
  );
}

const RESET_CYCLES: ResetCycle[] = ['none', 'monthly', 'rolling_30d'];
const CUTOFFS: CutoffMode[] = ['hard_cut', 'graceful_drain'];

/** Collapsible advanced sections: PP+trusted_proxies, guard, rate-limit/bandwidth, traffic/multiplier, timeouts. */
export function RouteAdvancedEditors({ form, errors, onPatch, clearHint }: {
  form: RouteFormState; errors: Errs; onPatch: Patch; clearHint?: string;
  initial?: Pick<RouteResponse, 'protocol' | 'cutoff_mode_override'> | null;
}) {
  const { t } = useTranslation('routes');
  const err = (key: string) => (errors[key] ? t(`validation.${errors[key]}`) : undefined);
  const set = (patch: Partial<RouteFormState>) => onPatch(patch);
  const inbound = INBOUND_PP.includes(form.inbound_proxy_protocol) ? form.inbound_proxy_protocol : '';
  const outbound = OUTBOUND_PP.includes(form.outbound_proxy_protocol) ? form.outbound_proxy_protocol : '';
  const hardCut = form.cutoff_mode_override === 'hard_cut';
  const cutoffHint = hardCut ? t('fields.hardCutHint') : clearHint;

  return (
    <div className="space-y-2">
      <details className="rt-fold">
        <summary><Network size={17} aria-hidden />{t('advanced.proxyProtocol')}</summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <FormField id="adv-inbound-pp" error={err('inbound_proxy_protocol')} label={t('fields.inboundProxyProtocol')} hint={t('fields.inboundProxyProtocolHint')}>
            <select id="adv-inbound-pp" className={inputClass} value={inbound}
              aria-invalid={errors.inbound_proxy_protocol ? true : undefined}
              onChange={(e) => set({ inbound_proxy_protocol: e.target.value as ProxyProtoMode })}>
              {!inbound && <option value="" disabled>{t('fields.chooseProxyVersion')}</option>}
              {INBOUND_PP.map((v) => <option key={v} value={v}
                disabled={v === 'v1' && form.protocol !== 'tcp'}>{t(`proxyInbound.${v}`)}</option>)}
            </select>
          </FormField>
          <FormField id="adv-outbound-pp" error={err('outbound_proxy_protocol')} label={t('fields.outboundProxyProtocol')} hint={t('fields.outboundProxyProtocolHint')}>
            <select id="adv-outbound-pp" className={inputClass} value={outbound}
              aria-invalid={errors.outbound_proxy_protocol ? true : undefined}
              onChange={(e) => set({ outbound_proxy_protocol: e.target.value as OutboundProxyProto })}>
              {!outbound && <option value="" disabled>{t('fields.chooseProxyVersion')}</option>}
              {OUTBOUND_PP.map((v) => <option key={v} value={v}
                disabled={v === 'v1' && form.protocol !== 'tcp'}>
                {t(`proxyOutbound.${v}`)}</option>)}
            </select>
          </FormField>
        </div>
        <div className="mt-3">
          <TextListEditor id="adv-trusted-proxies" label={t('fields.trustedProxies')} hint={t('fields.cidrListHint')}
            value={form.trusted_proxies_text} error={err('trusted_proxies_text')}
            onChange={(v) => set({ trusted_proxies_text: v })} />
        </div>
      </details>

      <details className="rt-fold">
        <summary><ShieldCheck size={17} aria-hidden />{t('advanced.guard')}</summary>
        <div className="mt-3 space-y-3">
          <div className="grid gap-2 sm:grid-cols-2">
            <p className="text-sm text-muted-foreground">{t('guard.blockPort25')}</p>
            <CheckField id="guard-block-ssrf" label={t('guard.blockSsrfPrivate')} checked={form.guard_block_ssrf_private} onChange={(v) => set({ guard_block_ssrf_private: v })} />
            <CheckField id="guard-require-tls" label={t('guard.requireTls')} checked={form.guard_require_tls} onChange={(v) => set({ guard_require_tls: v, guard_allow_http_websocket: v ? false : form.guard_allow_http_websocket })} />
            <CheckField id="guard-reject-empty-sni" label={t('guard.rejectEmptySni')} checked={form.guard_reject_empty_sni} onChange={(v) => set({ guard_reject_empty_sni: v, guard_allow_http_websocket: v ? false : form.guard_allow_http_websocket })} />
            {form.guard_block_plain_http && !form.guard_require_tls && !form.guard_reject_empty_sni &&
              <CheckField id="guard-websocket" label={t('guard.allowHttpWebsocket')} checked={form.guard_allow_http_websocket} onChange={(v) => set({ guard_allow_http_websocket: v })} />}
            <CheckField id="guard-peek" label={t('guard.blockPlainHttp')} checked={form.guard_block_plain_http} onChange={(v) => set({ guard_block_plain_http: v, guard_allow_http_websocket: v && form.guard_allow_http_websocket })} />
            <CheckField id="guard-bittorrent" label={t('guard.blockHttpBittorrent')} checked={form.guard_block_http_bittorrent} onChange={(v) => set({ guard_block_http_bittorrent: v })} />
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <NumField id="guard-peek-timeout" label={t('guard.peekTimeoutMs')} value={form.guard_peek_timeout_ms} error={err('guard_peek_timeout_ms')} onChange={(v) => set({ guard_peek_timeout_ms: v })} />
            <NumField id="guard-max-conns" label={t('guard.maxConcurrentConns')} hint={t('advanced.zeroUnset')} value={form.guard_max_concurrent_conns} error={err('guard_max_concurrent_conns')} onChange={(v) => set({ guard_max_concurrent_conns: v })} />
            <NumField id="guard-max-src" label={t('guard.maxConcurrentPerIp')} hint={t('advanced.zeroUnset')} value={form.guard_max_concurrent_per_ip} error={err('guard_max_concurrent_per_ip')} onChange={(v) => set({ guard_max_concurrent_per_ip: v })} />
          </div>
          <TextListEditor id="guard-allow" label={t('guard.srcAllowCidrs')} hint={t('fields.cidrListHint')} value={form.guard_src_allow_text} error={err('guard_src_allow_text')} onChange={(v) => set({ guard_src_allow_text: v })} />
          <TextListEditor id="guard-deny" label={t('guard.srcDenyCidrs')} hint={t('fields.cidrListHint')} value={form.guard_src_deny_text} error={err('guard_src_deny_text')} onChange={(v) => set({ guard_src_deny_text: v })} />
          <p className="text-xs text-muted-foreground">{t('guard.sniHint')}</p>
          <TextListEditor id="guard-sni-allow" label={t('guard.sniWhitelist')} value={form.guard_sni_whitelist_text} error={err('guard_sni_whitelist_text')} onChange={(v) => set({ guard_sni_whitelist_text: v })} />
          <TextListEditor id="guard-sni-deny" label={t('guard.sniBlacklist')} value={form.guard_sni_blacklist_text} error={err('guard_sni_blacklist_text')} onChange={(v) => set({ guard_sni_blacklist_text: v })} />
        </div>
      </details>

      <details className="rt-fold">
        <summary><Gauge size={17} aria-hidden />{t('advanced.rateLimit')}</summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <NumField id="rate-burst" label={t('rateLimit.burstBytes')} hint={t('advanced.zeroUnset')} value={form.rate_burst_bytes} error={err('rate_burst_bytes')} onChange={(v) => set({ rate_burst_bytes: v })} />
          <NumField id="rate-max-conns" label={t('rateLimit.maxConns')} hint={t('advanced.zeroUnset')} value={form.rate_max_conns} error={err('rate_max_conns')} onChange={(v) => set({ rate_max_conns: v })} />
          <p className="text-xs text-muted-foreground sm:col-span-2">{t('fields.bandwidthHint')}</p>
          <NumField id="bw-up" label={t('fields.bandwidthUpBps')} hint={clearHint} value={form.bandwidth_up_bps} error={err('bandwidth_up_bps')} onChange={(v) => set({ bandwidth_up_bps: v })} />
          <NumField id="bw-down" label={t('fields.bandwidthDownBps')} hint={clearHint} value={form.bandwidth_down_bps} error={err('bandwidth_down_bps')} onChange={(v) => set({ bandwidth_down_bps: v })} />
          <NumField id="override-max-conns" label={t('fields.maxConcurrentConnsOverride')} hint={clearHint} value={form.max_concurrent_conns_override} error={err('max_concurrent_conns_override')} onChange={(v) => set({ max_concurrent_conns_override: v })} />
          <NumField id="override-max-src" label={t('fields.maxConcurrentPerIpOverride')} hint={clearHint} value={form.max_concurrent_per_ip_override} error={err('max_concurrent_per_ip_override')} onChange={(v) => set({ max_concurrent_per_ip_override: v })} />
        </div>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <FormField id="cutoff-override" label={t('fields.cutoffModeOverride')} hint={cutoffHint}
            error={err('cutoff_mode_override')}>
            <select id="cutoff-override" className={inputClass} value={form.cutoff_mode_override}
              onChange={(e) => set({ cutoff_mode_override: e.target.value as '' | CutoffMode })}>
              <option value="">{t('fields.unset')}</option>
              {CUTOFFS.map((c) => <option key={c} value={c}>{t(`cutoff.${c}`)}</option>)}
            </select>
          </FormField>
          <div className="grid grid-cols-2 gap-3">
            <NumField id="tcp-idle" label={t('fields.tcpIdleTimeout')} hint={clearHint} value={form.tcp_idle_timeout_secs} error={err('tcp_idle_timeout_secs')} onChange={(v) => set({ tcp_idle_timeout_secs: v })} />
            <NumField id="udp-idle" label={t('fields.udpIdleTimeout')} hint={clearHint} value={form.udp_idle_timeout_secs} error={err('udp_idle_timeout_secs')} onChange={(v) => set({ udp_idle_timeout_secs: v })} />
          </div>
        </div>
      </details>

      <details className="rt-fold">
        <summary><Timer size={17} aria-hidden />{t('advanced.traffic')}</summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          <NumField id="traffic-limit" label={t('fields.trafficLimitBytes')} hint={clearHint} value={form.traffic_limit_bytes} error={err('traffic_limit_bytes')} onChange={(v) => set({ traffic_limit_bytes: v })} />
          <FormField id="traffic-reset" label={t('fields.trafficResetCycle')}>
            <select id="traffic-reset" className={inputClass} value={form.traffic_reset_cycle}
              onChange={(e) => set({ traffic_reset_cycle: e.target.value as ResetCycle })}>
              {RESET_CYCLES.map((c) => <option key={c} value={c}>{t(`resetCycle.${c}`)}</option>)}
            </select>
          </FormField>
          <NumField id="traffic-alert" label={t('fields.trafficAlertPct')} hint={clearHint} value={form.traffic_alert_pct} error={err('traffic_alert_pct')} onChange={(v) => set({ traffic_alert_pct: v })} />
          <FormField id="expires-at" label={t('fields.expiresAt')} hint={clearHint} error={err('expires_at')}>
            <input id="expires-at" type="datetime-local" className={inputClass} value={form.expires_at}
              onChange={(e) => set({ expires_at: e.target.value })} />
          </FormField>
          <FormField id="listen-ip" label={t('fields.listenIpOverride')} hint={clearHint} error={err('listen_ip_override')}>
            <input id="listen-ip" className={inputClass} value={form.listen_ip_override} onChange={(e) => set({ listen_ip_override: e.target.value })} />
          </FormField>
          <FormField id="egress-bind" label={t('fields.egressBindIpOverride')} hint={clearHint} error={err('egress_bind_ip_override')}>
            <input id="egress-bind" className={inputClass} value={form.egress_bind_ip_override} onChange={(e) => set({ egress_bind_ip_override: e.target.value })} />
          </FormField>
        </div>
      </details>
    </div>
  );
}
