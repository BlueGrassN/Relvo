import { Check, Copy, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { listenerSnippet, type ManagedEndpoint } from './managed';
import { formatHostPort } from '../../lib/hostPort';

/** Only the server-assigned port goes in the agent's local listener. */
export function ListenerGuide({ endpoint, existing, created }: {
  endpoint: ManagedEndpoint; existing?: boolean; created?: boolean;
}) {
  const { t } = useTranslation('nodes');
  const snippet = listenerSnippet(endpoint);
  return <section className="net-listener rv-enter space-y-2">
    <h3 className="flex flex-wrap items-center gap-2 font-medium">
      <ShieldCheck size={16} className="text-primary" aria-hidden />{t('setup.assigned')}
      <bdi className="font-mono">{formatHostPort(endpoint.addr, endpoint.port)}</bdi>
    </h3>
    {created && <p>{t('setup.groupCreated')}</p>}
    {existing ? <>
      <p>{t('setup.sync')}</p>
      <details>
        <summary className="cursor-pointer font-medium text-primary">{t('setup.config')}</summary>
        <p className="mt-2">{t('setup.instructions')}</p>
        <CopyListener snippet={snippet} key={snippet} />
      </details>
    </> : <p>{t('setup.command')}</p>}
  </section>;
}

export function CopyListener({ snippet }: { snippet: string }) {
  const { t } = useTranslation('nodes');
  const [copyStatus, setCopyStatus] = useState<'copied' | 'error'>();
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopyStatus('copied');
    } catch {
      setCopyStatus('error');
    }
  };
  return <>
        <pre className="my-2 select-all whitespace-pre-wrap">{snippet}</pre>
        <button type="button" className="rv-btn" onClick={() => void copy()} aria-live="polite">
          {copyStatus === 'copied' ? <Check aria-hidden /> : <Copy aria-hidden />}
          {t(copyStatus === 'copied' ? 'actions.copied' : 'setup.copyConfig')}
        </button>
        {copyStatus === 'error' && <p role="alert" className="text-danger">{t('token.copyFailed')}</p>}
  </>;
}
