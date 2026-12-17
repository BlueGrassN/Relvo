import { CheckCircle2 } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { isValidIp } from '../routeValidate';
import { FormField } from '../RuleField';
import { destinationHost, parseDestination, type Destination, type ParseError } from './parse';

interface Props {
  id: string;
  target: Destination;
  ipOnly?: boolean;
  hostError?: string;
  portError?: string;
  onChange: (fields: Partial<Destination>) => void;
  onPasteRows?: (text: string) => void;
  preserveOnPasteError?: boolean;
}

type Notice = ParseError | 'filled' | 'hostOnly';

/** Intercept before the browser inserts the clipboard contents. Only fields
 * accepted by the parser can enter a wizard, plugin draft or batch preview. */
export function TargetFields({ id, target, ipOnly, hostError, portError, onChange, onPasteRows, preserveOnPasteError }: Props) {
  const { t } = useTranslation('routes');
  const [notice, show] = useState<Notice | null>(null);
  const bad = (reason: ParseError) => {
    show(reason);
    onChange({ host: '', port: '' });
  };
  const paste = (text: string, fromClipboard = false) => {
    if (onPasteRows && /[\r\n]/.test(text.trim())) {
      onPasteRows(text);
      return;
    }
    const parsed = parseDestination(text, true);
    if ('error' in parsed) {
      if (fromClipboard && preserveOnPasteError) return show(parsed.error);
      return bad(parsed.error);
    }
    show(parsed.port ? 'filled' : 'hostOnly');
    onChange(parsed);
  };
  const editHost = (text: string) => {
    // Also handle autofill and input events that bypass onPaste. Allow
    // incomplete IP literals during manual entry, never URI syntax.
    if (/[^a-z0-9.:[\]-]/i.test(text) || text.length > 254) return paste(text);
    if (text.length > target.host.length + 1 && text.includes(':')) return paste(text);
    show(null);
    onChange({ host: text });
  };
  const editPort = (text: string, fromClipboard = false) => {
    if (!/^\d{0,5}$/.test(text)) {
      show('invalidPort');
      if (!fromClipboard || !preserveOnPasteError) onChange({ port: '' });
      return;
    }
    show(null);
    onChange({ port: text });
  };
  const completeHost = () => {
    if (!target.host) return;
    const host = destinationHost(target.host);
    if (!host) return paste(target.host);
    if (host !== target.host) onChange({ host });
  };

  const success = notice === 'filled' || notice === 'hostOnly';
  const incompatible = ipOnly && destinationHost(target.host) && !isValidIp(target.host);
  const hostIssue = incompatible ? t('validation.udpIp') : notice && !success && notice !== 'invalidPort'
    ? t('targets.' + notice) : !destinationHost(target.host) ? hostError : undefined;
  const portIssue = notice === 'invalidPort' ? t('targets.invalidPort') : portError;
  return (
    <>
      <FormField id={id + '-host'} label={t('targets.host')} error={hostIssue}>
        <input id={id + '-host'} className="rv-field" value={target.host} placeholder={ipOnly ? '203.0.113.1' : 'example.com'}
          autoComplete="off" autoCapitalize="none" spellCheck={false} dir="ltr"
          onPaste={event => { event.preventDefault(); paste(event.clipboardData.getData('text/plain'), true); }}
          onDrop={event => { event.preventDefault(); paste(event.dataTransfer.getData('text/plain'), true); }}
          onChange={event => editHost(event.target.value)} onBlur={completeHost} />
      </FormField>
      <FormField id={id + '-port'} label={t('targets.port')} error={portIssue}>
        <input id={id + '-port'} className="rv-field" value={target.port} placeholder="443"
          autoComplete="off" inputMode="numeric" dir="ltr"
          onPaste={event => { event.preventDefault(); editPort(event.clipboardData.getData('text/plain').trim(), true); }}
          onDrop={event => { event.preventDefault(); editPort(event.dataTransfer.getData('text/plain').trim(), true); }}
          onChange={event => editPort(event.target.value)} />
      </FormField>
      {success && !incompatible && !portIssue && <p role="status" className="col-span-full flex items-center gap-1.5 text-xs text-primary rv-enter">
        <CheckCircle2 aria-hidden className="shrink-0" size={15} />{t('targets.' + notice)}
      </p>}
    </>
  );
}
