import { expect, it } from 'vitest';
import { canSuggestPublic } from './publicSuggestion';
import { listenerSnippet, managedEndpoint } from './managed';

it.each(['10.1.1.1', 'fd12:34::1', '192.168.1.1', '127.0.0.1', '192.0.2.1', '100.64.1.1', '172.17.2.3',
  '::ffff:10.0.0.1', '::ffff:7f00:1', '::', '2001:db8::2', 'fe80::2', '198.18.0.1', 'test.internal', 'office.lan', 'internal',
  'edge.example.com:443', 'https://example.com', '127.1', '010.0.0.1'])('keeps %s out of the public shortcut', host => {
  expect(canSuggestPublic(host)).toBe(false);
});
it.each(['1.1.1.1', '2606:4700:4700::1111', 'edge.example.org'])('allows explicit reuse of %s', host => {
  expect(canSuggestPublic(host)).toBe(true);
});
it('shows a listener only after a valid server reservation', () => {
  const endpoint = { mode: 'auto_tls' as const, addr: 'edge.example.com', port: 21000 };
  expect(managedEndpoint({ ...endpoint, port: 0 })).toBeNull();
  expect(managedEndpoint({ mode: 'auto_tls', addr: endpoint.addr })).toBeNull();
  expect(listenerSnippet(endpoint)).toBe('[[tunnel_listens]]\nscheme = "tls"\nlisten_addr = "0.0.0.0:21000"');
  expect(listenerSnippet({ ...endpoint, addr: 'fd00::1' })).toContain('[::]:21000');
});
