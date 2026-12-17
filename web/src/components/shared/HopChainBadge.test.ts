import { describe, expect, it } from 'vitest';
import { buildHopChainItems } from './HopChainBadge';

describe('buildHopChainItems', () => {
  it('orders hops by hop_index and appends targets as host:port', () => {
    const items = buildHopChainItems(
      [
        { hop_index: 1, endpoint: 'b.example:8443', scheme: 'wss' },
        { hop_index: 0, endpoint: 'a.example:443' },
      ],
      [{ host: '10.0.0.8', port: 8080 }],
    );
    expect(items.map((item) => item.primary)).toEqual([
      'a.example:443',
      'b.example:8443',
      '10.0.0.8:8080',
    ]);
    expect(items.map((item) => item.kind)).toEqual(['hop', 'hop', 'target']);
    expect(items[1]?.secondary).toBe('wss');
  });

  it('brackets IPv6 targets with ports without changing hop endpoints or host-only fallbacks', () => {
    const hopEndpoint = '[2001:db8::5]:443';
    const items = buildHopChainItems([{ endpoint: hopEndpoint }], [
      { host: ' 2001:DB8::6 ', port: 8443 },
      { host: '[2001:db8::7]', port: 53 },
      { host: 'target.example.invalid', port: 8080 },
      { host: '2001:db8::8', port: null },
      { host: '2001:db8::9' },
      { host: ' ', port: 443 },
    ]);
    expect(items.map((item) => item.primary)).toEqual([
      hopEndpoint, '[2001:DB8::6]:8443', '[2001:db8::7]:53', 'target.example.invalid:8080',
      '2001:db8::8', '2001:db8::9',
    ]);
  });

  it('falls back to node_id prefix when endpoint/server_name are missing', () => {
    const items = buildHopChainItems([{ node_id: '12345678-aaaa-bbbb' }], []);
    expect(items[0]?.primary).toBe('12345678');
  });

  it('drops blank entries and tolerates nullish input', () => {
    expect(buildHopChainItems(null, undefined)).toEqual([]);
    expect(buildHopChainItems([{ endpoint: '  ' }], [{ host: '' }, {}])).toEqual([]);
    expect(buildHopChainItems(undefined, [{ host: 'example.internal' }])).toEqual([
      expect.objectContaining({ primary: 'example.internal' }),
    ]);
  });
});
