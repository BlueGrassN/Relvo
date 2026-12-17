/** Shared IP-literal predicates for route forms and address presentation. */
export function isValidIpv4(v: string): boolean {
  const parts = v.trim().split('.');
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}
export function isValidIpv6(v: string): boolean {
  const s = v.trim().toLowerCase();
  if (!s || s.includes(':::')) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const groups = (part: string) => (part === '' ? [] : part.split(':'));
  const all = [...groups(halves[0] ?? ''), ...(halves[1] !== undefined ? groups(halves[1]) : [])];
  const hasV4Tail = all.length > 0 && (all[all.length - 1]?.includes('.') ?? false);
  const okGroups = all.every((g, i) => (hasV4Tail && i === all.length - 1 ? isValidIpv4(g) : /^[0-9a-f]{1,4}$/.test(g)));
  if (!okGroups) return false;
  const count = all.length + (hasV4Tail ? 1 : 0);
  return halves.length === 2 ? count <= 7 : count === 8;
}
