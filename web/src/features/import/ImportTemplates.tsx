import { Download } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { MAX_IMPORT_ITEMS, type DirectTemplate, type ImportFormatId } from './importLogic';

// Only fixed, synthetic examples are ever used in download links.
const clipboard = '1.1.1.1:443|web|18080';
const legacy = 'web#18080#1.1.1.1#443';
const legacyJson = JSON.stringify([{ name: 'web', listen_port: 18080, target_host: '1.1.1.1', target_port: 443 }], null, 2);
const nyanpass = '{"dest":["1.1.1.1:443"],"listen_port":18080,"name":"web"}';
const flvx = JSON.stringify({
  version: '1.0', exportedAt: 1700000000000,
  tunnels: [{
    id: 1, name: 'edge', type: 1, status: 1, trafficRatio: 1, flow: 1, protocol: 'tls',
    chainTunnels: [{ id: 2, tunnelId: 1, chainType: '1', nodeId: 3, protocol: 'tls', strategy: 'round', inx: 1 }],
  }],
  forwards: [{
    id: 4, name: 'web', tunnelId: 1, status: 1, remoteAddr: '1.1.1.1:443', strategy: 'fifo',
    proxyProtocol: 0, forwardPorts: [{ nodeId: 3, port: 18080 }],
  }],
}, null, 2);
const aurora = JSON.stringify({
  data: { port: {
    id: 5, serverId: 2, num: 18080, externalNum: null, config: {}, isActive: true,
    forwardRule: { id: 3, portId: 5, method: 'SOCAT', isActive: true,
      config: { type: 'ALL', remote_address: '1.1.1.1', remote_port: 443 } },
  } },
}, null, 2);
const portQuery = `query {
  port(id: 5) {
    id serverId num externalNum config isActive
    forwardRule { id portId method isActive config }
  }
}`;

function Sample({ file, text }: { file: string; text: string }) {
  const { t } = useTranslation('import');
  return (
    <a className="rv-btn text-xs text-primary" download={file}
      href={`data:text/plain;charset=utf-8,${encodeURIComponent(text + '\n')}`}>
      <Download aria-hidden />{t('templates.download', { file })}
    </a>
  );
}

const samples: Record<Exclude<ImportFormatId, DirectTemplate>, { file: string; text: string }> = {
  realm: { file: 'realm.toml', text: '[[endpoints]]\nlisten = "0.0.0.0:18080"\nremote = "1.1.1.1:443"' },
  gost_v3: {
    file: 'gost-v3.yaml',
    text: `services:
  - name: web
    addr: ":18080"
    handler:
      type: tcp
    listener:
      type: tcp
    forwarder:
      nodes:
        - name: origin
          addr: "1.1.1.1:443"`,
  },
  generic_json: {
    file: 'rules.json',
    text: '[{"name":"web","listen_port":18080,"target_host":"1.1.1.1","target_port":443,"protocol":"tcp"}]',
  },
  generic_csv: {
    file: 'rules.csv',
    text: 'name,listen_port,target_host,target_port,protocol\nweb,18080,1.1.1.1,443,tcp',
  },
};

export function ImportSample({ format }: { format: Exclude<ImportFormatId, DirectTemplate> }) {
  const { t } = useTranslation('import');
  return (
    <div className="space-y-2 text-xs text-muted-foreground">
      <Sample {...samples[format]} />
      <p>{t('templates.udpHint')}</p>
    </div>
  );
}

export function ImportTemplateGuide({ format }: { format: DirectTemplate }) {
  const { t } = useTranslation('import');
  const text = format === 'flux' ? clipboard : format === 'nyanpass_legacy' ? legacy : nyanpass;
  return (
    <div aria-live="polite" className="rv-enter space-y-2 rounded-xl bg-background p-4 text-xs text-muted-foreground">
      {format === 'aurora' ? (
        <>
          <p className="font-medium text-foreground">{t('templates.aurora')}</p>
          <details>
            <summary className="cursor-pointer text-primary">{t('templates.query')}</summary>
            <pre className="mt-2 whitespace-pre-wrap break-all select-all text-foreground">{portQuery}</pre>
          </details>
          <Sample file="aurora.json" text={aurora} />
        </>
      ) : (
        <>
          <p className="font-medium text-foreground">
            {t(format === 'nyanpass' ? 'templates.jsonLines' : 'templates.input', { max: MAX_IMPORT_ITEMS })}
          </p>
          {format !== 'nyanpass' && <p>{t(format === 'flux' ? 'templates.flux' : 'templates.legacy')}</p>}
          <code className="block break-all text-sm text-foreground">{text}</code>
          {format === 'flux' && <p>{t('templates.flvx')}</p>}
          <div className="flex flex-wrap gap-2">
            <Sample file={format === 'nyanpass' ? 'nyanpass.jsonl' : format + '.txt'} text={text} />
            {format === 'flux' && <Sample file="flvx.json" text={flvx} />}
            {format === 'nyanpass_legacy' && <Sample file="nyanpass_legacy.json" text={legacyJson} />}
            {format === 'nyanpass' && <Sample file="nyanpass.json" text={'[' + nyanpass + ']'} />}
          </div>
        </>
      )}
      <p>{t('templates.limits')}</p>
      <details>
        <summary className="text-primary">{t('templates.details')}</summary>
        <div className="mt-2 space-y-2">
          <p>{t('templates.udpHint')}</p>
          <p>{t(format === 'aurora' ? 'templates.auroraMapping' : 'templates.mapping')}</p>
          <p>{t('templates.omitted')}</p>
        </div>
      </details>
    </div>
  );
}
