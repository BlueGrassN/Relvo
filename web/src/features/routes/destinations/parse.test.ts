import { describe, expect, it } from 'vitest';
import { emptyDraft, MAX_ROWS, pasteRows } from './batch';
import { parseDestination } from './parse';

const encode = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

describe('target address extraction', () => {
  it.each([
    [' ExAmple.net.:443 ', 'example.net', '443'],
    ['192.0.2.9:06535', '192.0.2.9', '6535'],
    ['[2001:db8::1]:65535', '2001:db8::1', '65535'],
    ['[::ffff:192.0.2.1]:1', '::ffff:192.0.2.1', '1'],
    ['https://example.net:443/?port=90#label', 'example.net', '443'],
    ['http://user:private@proxy.example/path', 'proxy.example', '80'],
    ['https://[2001:db8::12]/', '2001:db8::12', '443'],
    ['hy2://edge.example:7321/?auth=private', 'edge.example', '7321'],
    ['ss://' + encode('aes-128-gcm:private') + '@edge.example:443/?plugin=ignored', 'edge.example', '443'],
    ['ss://' + btoa('aes-128-gcm:priv@te@edge.example:443') + '#ignored', 'edge.example', '443'],
    ['ssr://' + encode('edge.example:8443:origin:aes-256-cfb:plain:cHJpdmF0ZQ/?remarks=dGVzdA'), 'edge.example', '8443'],
    ['vmess://' + encode(JSON.stringify({
      add: 'edge.example', host: 'decoy.example', port: 9191, id: 'private', ps: '节点',
    })), 'edge.example', '9191'],
    ['vmess://' + btoa('{"add":"2001:db8::1","port":"123","id":"private"}') + '#link', '2001:db8::1', '123'],
  ])('reads only host and port from entry %#', (input, host, port) => {
    expect(parseDestination(input)).toEqual({ host, port });
  });

  it.each(['vless', 'VMess', 'trojan', 'trojan-go', 'hysteria', 'hysteria2', 'tuic', 'socks', 'socks5', 'ss', 'anytls'])(
    'discards %s user info, transport hints, query and label',
    scheme => {
      const link = scheme + '://name:private%40part@[2001:db8::12]:8080/?sni=other.example&auth=private#label';
      expect(parseDestination(link)).toEqual({ host: '2001:db8::12', port: '8080' });
    },
  );

  it('allows a standalone host only when separately entering a port', () => {
    expect(parseDestination('edge.example', true)).toEqual({ host: 'edge.example', port: '' });
    expect(parseDestination('[2001:db8::12]', true)).toEqual({ host: '2001:db8::12', port: '' });
    expect(parseDestination('edge.example')).toEqual({ error: 'invalidPort' });
  });

  it.each([
    '', 'edge.example:0', 'edge.example:65536', 'edge.example: 80', 'edge.example:3.5',
    'edge.example:+80', 'example..:12', 'bad_label:123', '1.2.3.999:1', '010.0.0.1:1',
    '2001:db8::1:1234', '[2001:db8:::1]:123', '[edge.example]:80', '[::ffff:192.0.2.1::]:80',
    'user:private@edge.example:8443', 'edge.example:443/extra', 'edge.example:443\nother.example:80',
    'https://edge.example:', 'https://edge.example:abc', 'https://edge.example:0', 'http://[::1]:',
    'https://private@@edge.example:80', 'http://private\\@edge.example:80', 'socks5://private@edge.example',
    'trojan://private', 'vless://private@edge.example:65536', 'unknown://private@edge.example:8443',
    'vmess://not-base64', 'vmess://' + btoa('{"add":"private@example.org","port":443}'),
    'vmess://' + btoa('{"add":"example.org","port":[443]}'), 'vmess://' + btoa('{"host":"decoy","port":443}'),
    'ss://' + btoa('private@example.org:443'), 'ssr://' + encode('bad'), 'x'.repeat(8193),
  ])('rejects malformed input %# without returning any of the text', input => {
    expect(parseDestination(input)).toEqual({ error: expect.stringMatching(/^(invalidHost|invalidPort|invalidLink|unsupported|oneLine|tooLong)$/) });
  });
});

describe('batch paste', () => {
  const original = [
    { ...emptyDraft(0), host: 'before.example', port: '80' },
    { ...emptyDraft(1), remark: 'preserve', host: 'replaced.example', port: '443' },
    emptyDraft(2),
    { ...emptyDraft(3), host: 'after.example', port: '8080' },
  ];
  it('replaces only the selected row and keeps line numbers and positions on failure', () => {
    const result = pasteRows('vless://private@edge.example:123#label\r\n\r\nwrong:0\n[::1]:6443', original, 4, 1);
    expect(result).toEqual({ rows: [
      original[0],
      { key: 4, remark: 'preserve', host: 'edge.example', port: '123' },
      { ...emptyDraft(5), issue: 'invalidPort', line: 3 },
      { key: 6, remark: '', host: '::1', port: '6443' },
      original[3],
    ] });
  });

  it('appends without replacing filled rows and rejects overflow without partial inserts', () => {
    const row = 'edge.example:123\n';
    expect(pasteRows(row, original, 4)).toEqual({ rows: [
      original[0], original[1], original[3], { ...emptyDraft(4), host: 'edge.example', port: '123' },
    ] });
    expect(pasteRows(row.repeat(MAX_ROWS), original, 4)).toEqual({ error: 'tooMany' });
    expect(pasteRows('x'.repeat(262145), [], 0)).toEqual({ error: 'tooLarge' });
    expect(pasteRows(' \n ', [], 0)).toEqual({ error: 'empty' });
  });
});
