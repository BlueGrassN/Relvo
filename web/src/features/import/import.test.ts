import { describe, expect, it } from 'vitest';
import {
  FORMAT_REGISTRY_MIRROR,
  MAX_IMPORT_BYTES,
  detectFormatByContent,
  errorKeyForCode,
  formatLabelKey,
  isFormatSupported,
  summarizeRows,
  validateImportFile,
  warningKeyForCode,
  type PreviewRow,
} from './importLogic';

describe('FORMAT_REGISTRY mirror (importer/mod.rs:114-155)', () => {
  it('matches the Rust registry order and support flags', () => {
    expect(FORMAT_REGISTRY_MIRROR).toEqual([
      { id: 'flux', supported: true },
      { id: 'aurora', supported: true },
      { id: 'nyanpass', supported: true },
      { id: 'nyanpass_legacy', supported: true },
      { id: 'gost_v3', supported: true },
      { id: 'realm', supported: true },
      { id: 'generic_json', supported: true },
      { id: 'generic_csv', supported: true },
    ]);
    expect(isFormatSupported('gost_v3')).toBe(true);
    expect(isFormatSupported('flux')).toBe(true);
    expect(isFormatSupported('nyanpass_legacy')).toBe(true);
    expect(isFormatSupported('nyanpass')).toBe(true);
    expect(isFormatSupported('aurora')).toBe(true);
  });

  it('maps every id to a sources locale key', () => {
    expect(formatLabelKey('gost_v3')).toBe('sources.gostV3');
    expect(formatLabelKey('nyanpass_legacy')).toBe('sources.nyanpassLegacy');
    expect(formatLabelKey('generic_csv')).toBe('sources.genericCsv');
  });
});

describe('file validation (1 MiB mirror cap)', () => {
  it('rejects oversize before extension checks', () => {
    expect(validateImportFile('a.toml', MAX_IMPORT_BYTES + 1, 'realm')).toBe('tooLarge');
    expect(validateImportFile('a.toml', MAX_IMPORT_BYTES, 'realm')).toBeNull();
  });

  it('checks extensions for supported formats only', () => {
    expect(validateImportFile('a.yaml', 10, 'gost_v3')).toBeNull();
    expect(validateImportFile('a.YML', 10, 'gost_v3')).toBeNull();
    expect(validateImportFile('a.json', 10, 'gost_v3')).toBe('wrongExtension');
    expect(validateImportFile('a.csv', 10, 'generic_csv')).toBeNull();
    expect(validateImportFile('anything', 10, 'aurora')).toBe('wrongExtension');
    expect(validateImportFile('port.json', 10, 'aurora')).toBeNull();
    expect(validateImportFile('rules.JSONL', 10, 'nyanpass')).toBeNull();
    expect(validateImportFile('backup.json', 10, 'flux')).toBeNull();
  });

  it.each(['flux', 'nyanpass_legacy'] as const)('accepts an explicitly selected text file for %s', (format) => {
    expect(validateImportFile('rules.txt', MAX_IMPORT_BYTES, format)).toBeNull();
    expect(validateImportFile('rules.TXT', 10, format)).toBeNull();
    expect(validateImportFile('rules.txt.json', 10, format)).toBe(format === 'flux' ? null : 'wrongExtension');
    expect(validateImportFile('rules', 10, format)).toBe('wrongExtension');
    expect(validateImportFile('rules.json', MAX_IMPORT_BYTES + 1, format)).toBe('tooLarge');
  });
});

describe('detect_format display sniff (importer/mod.rs:361-379)', () => {
  it('mirrors the documented substrings', () => {
    expect(detectFormatByContent('[[endpoints]]\n')).toBe('realm');
    expect(detectFormatByContent('services:\n- name: x\n  handler: {type: forwarder}\n')).toBe('gost_v3');
    expect(detectFormatByContent('{"routes":[]}')).toBe('generic_json');
    expect(detectFormatByContent('listen_port,target_host\n8080,example.com')).toBe('generic_csv');
    expect(detectFormatByContent('hello world')).toBeNull();
    expect(detectFormatByContent('example.org:443|web|18080')).toBeNull();
    expect(detectFormatByContent('web#18080#example.org#443')).toBeNull();
    expect(detectFormatByContent('\uFEFF[[endpoints]]')).toBe('realm');
  });
});

describe('report helpers', () => {
  const row = (ok: boolean): PreviewRow => ({ index: 0, targets: [], ok, warnings: [] });

  it('summarizes accepted/rejected counts', () => {
    expect(summarizeRows([row(true), row(true), row(false)])).toEqual({
      total: 3,
      accepted: 2,
      rejected: 1,
    });
    expect(summarizeRows([])).toEqual({ total: 0, accepted: 0, rejected: 0 });
  });

  it('maps landed warning codes + frozen error codes', () => {
    expect(warningKeyForCode('unsupported_field')).toBe('warnings.unsupported_field');
    expect(warningKeyForCode('truncated_field')).toBe('warnings.truncated_field');
    expect(warningKeyForCode('direct_template')).toBe('warnings.direct_template');
    expect(warningKeyForCode('other')).toBe('warnings.fallback');
    expect(errorKeyForCode('IMPORT_UNSUPPORTED_FORMAT')).toBe('errors.IMPORT_UNSUPPORTED_FORMAT');
    expect(errorKeyForCode('SSRF_BLOCKED')).toBe('errors.SSRF_BLOCKED');
    expect(errorKeyForCode('WAT')).toBe('errors.UNKNOWN_ERROR');
  });
});
