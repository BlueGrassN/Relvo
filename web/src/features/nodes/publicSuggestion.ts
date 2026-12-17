import { z } from 'zod';
import { bareHost } from './managed';

/** A conservative shortcut for an operator-confirmed public address.
 * The service validates public_addrs for every save. DNS stays unresolved.
 * Other names and unusual IP representations can be entered separately. */
export function canSuggestPublic(value: string) {
  const host = value.trim().toLowerCase();
  if (!bareHost(host)) return false;
  if (z.ipv4().safeParse(host).success) {
    const [a, b, c] = host.split('.').map(Number);
    return a > 0 && a < 224 && a !== 10 && a !== 127
      && !(a === 100 && b >= 64 && b <= 127)
      && !(a === 169 && b === 254)
      && !(a === 172 && b >= 16 && b <= 31)
      && !(a === 192 && (b === 168 || b === 0 && [0, 2].includes(c) || b === 88 && c === 99))
      && !(a === 198 && (b === 18 || b === 19 || b === 51 && c === 100))
      && !(a === 203 && b === 0 && c === 113)
      && host !== '168.63.129.16';
  }
  if (host.includes(':')) {
    if (!z.ipv6().safeParse(host).success) return false;
    // Only ordinary global-unicast addresses. Exclude transition,
    // documentation, benchmark and special-use ranges.
    const [a, b] = host.split(':').map(part => Number.parseInt(part || '0', 16));
    return a >= 0x2000 && a < 0x4000 && a !== 0x2002
      && !(a === 0x2001 && (b <= 0x2f || b === 0xdb8))
      && !(a === 0x3fff && b < 0x1000);
  }
  const name = host.replace(/\.$/, '');
  return name.includes('.') && !/\.(?:local|internal|lan|localhost|home\.arpa|invalid|\d+)$/.test(name)
    && !name.split('.').some(label => label.startsWith('0x'));
}
