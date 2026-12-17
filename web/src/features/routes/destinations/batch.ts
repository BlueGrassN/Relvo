import { parseDestination, type Destination, type ParseError } from './parse';

export interface Draft extends Destination {
  remark: string;
  key: number;
  line?: number;
  issue?: ParseError;
}
export const MAX_ROWS = 100;
const MAX_PASTE_CHARS = 256 * 1024;

export const emptyDraft = (key: number): Draft => ({ key, remark: '', host: '', port: '' });

type BatchResult = { rows: Draft[] } | { error: 'tooMany' | 'tooLarge' | 'empty' };

/** Paste into a row replaces that destination and preserves its remark. The
 * dedicated paste box appends. Never discard other filled rows or silently truncate. */
export function pasteRows(text: string, rows: Draft[], startKey: number, at?: number): BatchResult {
  if (text.length > MAX_PASTE_CHARS) return { error: 'tooLarge' };
  const used = (d: Draft) => Boolean(d.remark || d.host || d.port || d.issue);
  const before = (at == null ? rows : rows.slice(0, at)).filter(used);
  const after = at == null ? [] : rows.slice(at + 1).filter(used);
  const inserted: Draft[] = [];
  let line = 0;
  for (const raw of text.split(/\r\n?|\n/)) {
    line++;
    if (!raw.trim()) continue;
    if (before.length + inserted.length + after.length >= MAX_ROWS) return { error: 'tooMany' };
    const item = parseDestination(raw);
    const draft = emptyDraft(startKey + inserted.length);
    if (at != null && !inserted.length) draft.remark = rows[at].remark;
    inserted.push('error' in item ? { ...draft, issue: item.error, line } : { ...draft, ...item });
  }
  return inserted.length ? { rows: [...before, ...inserted, ...after] } : { error: 'empty' };
}
