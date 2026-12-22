import { describe, expect, it } from 'vitest';
import {
  buildCreatePayload, buildUpdatePayload, emptyHop, emptyRouteForm, routeFormFromResponse,
  udpTunnelIssue, validateRouteForm, type RouteFormState,
} from './routeForm';
import type { RouteResponse } from './routesApi';
import en from '../../locales/en/routes.json';
import zh from '../../locales/zh/routes.json';

const id = (n: number) => '0ec108d1-ae3e-403e-b244-' + String(n).padStart(12, '0');
function localRule(): RouteFormState {
  const form = emptyRouteForm(id(1));
  form.protocol = 'udp';
  form.targets[0].host = 'service.example';
  form.targets[0].port = '7443';
  form.hops = ['wss', 'tls'].map((scheme, i) => ({
    ...emptyHop(), scheme, node_id: id(i + 5), endpoint: 'node' + i + '.example:443',
  }));
  return form;
}

describe('UDP forwarding', () => {
  it('accepts an exit-resolved hostname and preserves protocol and both listeners on update', () => {
    const form = localRule();
    expect(validateRouteForm(form, 'admin')).toEqual({});
    const saved: RouteResponse = {
      ...buildCreatePayload(form), id: id(9), lifecycle_state: 'active', traffic_used_bytes: 0,
      listen_port_start: 20001, listen_port_end: 20001, matcher_value: '20001',
    };
    const edit = routeFormFromResponse(saved);
    edit.targets[0].port = '9443';
    expect(validateRouteForm(edit, 'admin')).toEqual({});
    const body = buildUpdatePayload(edit, routeFormFromResponse(saved));
    expect(Object.keys(body)).toEqual(['targets']);
    expect({ ...saved, ...body }).toMatchObject({ protocol: 'udp', hops: saved.hops });
    expect(body.targets?.[0]).toMatchObject({ host: 'service.example', port: 9443 });
    for (const extra of [{ proof: 'test' }, { grant_id: id(3) }, { tunnel_credential: 'ab' }]) {
      const hidden = { ...saved, hops: [{ ...saved.hops[0], ...extra }, saved.hops[1]] };
      expect(validateRouteForm(edit, 'admin', undefined, hidden).protocol).toBe('udpTunnel');
    }
  });

  it.each(['udp', 'tcp_udp'] as const)('keeps literal IP matching for direct %s in both editors', protocol => {
    const direct = { ...localRule(), protocol, hops: [] };
    for (const variant of ['admin', 'portal'] as const) {
      direct.targets[0].host = 'service.example';
      expect(validateRouteForm(direct, variant)).toEqual({ 'targets.0.host': 'udpIp' });
      for (const host of ['2001:db8::a', '192.0.2.1']) {
        direct.targets[0].host = host;
        expect(validateRouteForm(direct, variant)).toEqual({});
      }
    }
  });

  it.each(['udp', 'tcp_udp'] as const)('supports hard cut on %s and while switching to TCP', protocol => {
    const direct = { ...localRule(), protocol, hops: [], cutoff_mode_override: 'hard_cut' as const };
    direct.targets[0].host = '192.0.2.1';
    const saved: RouteResponse = {
      ...buildCreatePayload(direct), id: id(9), lifecycle_state: 'active', traffic_used_bytes: 0,
    };
    for (const variant of ['admin', 'portal'] as const) {
      expect(validateRouteForm(direct, variant)).toEqual({});
      const edit = routeFormFromResponse(saved);
      edit.cutoff_mode_override = '';
      expect(validateRouteForm(edit, variant, undefined, saved)).toEqual({});
      expect(buildUpdatePayload(edit, routeFormFromResponse(saved)).cutoff_mode_override).toBeNull();
      edit.cutoff_mode_override = 'hard_cut';
      edit.protocol = 'tcp';
      expect(validateRouteForm(edit, variant, undefined, saved)).toEqual({});
      edit.cutoff_mode_override = 'graceful_drain';
      expect(validateRouteForm(edit, variant, undefined, saved)).toEqual({});
      expect(buildUpdatePayload(edit, routeFormFromResponse(saved)).cutoff_mode_override).toBe('graceful_drain');
      expect(validateRouteForm({ ...direct, protocol: 'tcp' }, variant)).toEqual({});
    }
  });

  it('does not silently convert unsupported hops or mixed transport to TCP', () => {
    const form = localRule();
    form.hops[0].scheme = 'cdn_wss';
    form.hops[0].endpoint = 'edge.example:443/link';
    expect(validateRouteForm(form, 'admin')).toEqual({});
    expect(buildCreatePayload(form)).toMatchObject({ protocol: 'udp',
      hops: [{ scheme: 'cdn_wss', endpoint: 'edge.example:443/link' }, { scheme: 'tls' }] });
    for (const hop of [{ scheme: 'raw' }, { scheme: 'other' },
      { origin: 'peer' as const }]) {
      const draft = { ...form, hops: [{ ...form.hops[0], ...hop }, form.hops[1]] };
      expect(udpTunnelIssue(draft)).toBe('errors.mode');
      expect(validateRouteForm(draft, 'admin').protocol).toBe('udpTunnel');
      expect(draft.protocol).toBe('udp');
    }
    expect(udpTunnelIssue({ ...form, protocol: 'tcp_udp' })).toBe('errors.mode');
    expect(udpTunnelIssue({ ...form, matcher_type: 'tls_sni' })).toBe('errors.mode');
    expect(udpTunnelIssue({ ...form, direction: 'reverse' })).toBe('errors.mode');
  });

  it.each(['auto', 'v2'] as const)('uses trusted %s input and v2 output on a UDP tunnel', inbound => {
    const f = localRule();
    const configured: RouteFormState = {
      ...f, inbound_proxy_protocol: inbound, outbound_proxy_protocol: 'v2', trusted_proxies_text: '192.0.2.6',
    };
    expect(validateRouteForm(configured, 'admin')).toEqual({});
    const patch = { inbound_proxy_protocol: inbound, outbound_proxy_protocol: 'v2', trusted_proxies: ['192.0.2.6'] };
    expect(buildCreatePayload(configured)).toMatchObject(patch);
    expect(buildUpdatePayload(configured, f)).toEqual(patch);
    expect(buildUpdatePayload(f, configured)).toEqual({
      inbound_proxy_protocol: 'off', outbound_proxy_protocol: 'off', trusted_proxies: [],
    });
  });

  it('explains native listeners without banning supported UDP headers in both locales', () => {
    for (const locale of [en, zh]) {
      const message = locale.errors.SIGNED_TUNNEL_UDP_UNAVAILABLE;
      for (const term of ['UDP', 'TLS', 'WSS']) expect(message).toContain(term);
      expect(message).not.toContain('PROXY');
    }
  });
});
