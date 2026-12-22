import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { MAX_IMPORT_ITEMS, type ImportFormatId } from './importLogic';
import { ImportSourceError, inspectImportSource } from './importSource';

const fixture = (name: string) =>
  readFileSync(new URL('../../../../crates/relvo-panel-core/tests/import_structured/' + name, import.meta.url), 'utf8');
const flvx = fixture('flvx.json');
const aurora = fixture('aurora.json');
const nyanpass = fixture('nyanpass.jsonl');

describe('local file checks before preview', () => {
  it('accepts the same UTF-8 documents as the Rust fixtures, including escaped names and bracketed IPv6', () => {
    const decorated = '\uFEFF' + flvx.replace('"web"', JSON.stringify('edge\\":港:入口')).replaceAll('\n', '\r\n');
    expect(inspectImportSource('flux', 'rules.JSON', decorated)).toBeUndefined();
    expect(inspectImportSource('nyanpass', 'rules.jsonl', nyanpass)).toBeUndefined();
    expect(inspectImportSource('flux', 'rules.txt', '[2001:db8::1]:443|example|8080')).toBeUndefined();
    expect(inspectImportSource('nyanpass_legacy', 'rules.txt', 'test#8080#example.org#443')).toBeUndefined();
  });

  it.each(['nyanpass_legacy', 'nyanpass'] as const)('checks %s JSON arrays before upload', format => {
    const file = format + '.json';
    const good = fixture(file);
    expect(inspectImportSource(format, file, good)).toBeUndefined();
    for (const bad of ['[]', fixture(format === 'nyanpass' ? 'nyanpass_legacy.json' : 'nyanpass.json'),
      good.replace('{', '{"name":"duplicate",'), good.replace('{', '{"token":"private",'),
      good.replace('18080', '18080.5'), good.replace('example.org', 'private@example.org')]) {
      expect(() => inspectImportSource(format, file, bad)).toThrow(ImportSourceError);
    }
  });

  it.each([['ALL', 'tcp_udp'], ['UDP', 'udp'], ['TCP', 'tcp']])('retains the source SOCAT protocol %s', (type, expected) => {
    expect(inspectImportSource('aurora', 'port.json', aurora.replace('ALL', type))).toBe(expected);
  });

  it.each([
    ['flux','backup.json'],['aurora','port.json'],['nyanpass','rules.jsonl'],['flux','rules.txt'],
    ['nyanpass_legacy','rules.txt'],['generic_json','rules.json'],['realm','rules.toml'],
    ['generic_csv','rules.csv'],['gost_v3','rules.yaml'],
  ] satisfies [ImportFormatId,string][])('blocks complete backups even if renamed as %s/%s', (format, name) => {
    const content = flvx.replace('{', '{"nodes":[{"secret":"fixture-private|#"}],');
    expect(() => inspectImportSource(format, name, content)).toThrow(ImportSourceError);
  });

  it.each([
    ['flux', flvx.replace('"inFlow": 2468', '"inFlow": {"private":1}')],
    ['flux', flvx.replace('"trafficRatio": 1', '"trafficRatio": 1,"extra":true')],
    ['flux', flvx.replace('"1.0"', '"1.1"')],
    ['flux', flvx.replace('"proxyProtocol": 0', '"proxyProtocol": 1,"proxyProtocol": 0')],
    ['flux', flvx.replace('"nodeId": 3', '"nodeId": 8,"node\\u0049d": 3')],
    ['flux', flvx.replace('example.org:443', 'user:password@example.org:443')],
    ['aurora', aurora.replace('"ALL"', '"UNKNOWN"')],
    ['aurora', aurora.replace('"SOCAT"', '"GOST"')],
    ['aurora', aurora.replace('"config": {}', '"config": {"extra":true}')],
    ['aurora', aurora.replace('"config": {}', '"config": {"private":true},"config":{}')],
    ['aurora', aurora.replace('"data":', '"errors":[],"data":')],
    ['nyanpass', nyanpass.replace('"dest":', '"policy":{},"dest":')],
    ['nyanpass', nyanpass.replace('"dest":', '"dest":[{"private":true}],"dest":')],
    ['nyanpass', nyanpass.replace('"dest":', '"targets":')],
    ['nyanpass', nyanpass.replace('\n', '')],
    ['nyanpass', nyanpass.repeat(MAX_IMPORT_ITEMS/2+1)],
  ] satisfies [ImportFormatId,string][])('stops unrecognized fields and ambiguous documents in %s', (format, content) => {
    expect(() => inspectImportSource(format, 'rules.json', content)).toThrow(ImportSourceError);
  });

  it('keeps native formats and normal row validation available to the server', () => {
    expect(inspectImportSource('realm', 'a.toml', '[[endpoints]]')).toBeUndefined();
    expect(inspectImportSource('generic_json', 'a.json', '{"items":[]}')).toBeUndefined();
    expect(inspectImportSource('gost_v3', 'a.yaml', '{services: []}')).toBeUndefined();
    expect(inspectImportSource('nyanpass', 'a.jsonl', nyanpass.replace('18080', '0'))).toBeUndefined();
    expect(inspectImportSource('flux', 'a.json', flvx.replace('"status": 1', '"status": 0'))).toBeUndefined();
  });
});
