import { ArrowDown, ArrowUp, Plus, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { AgentEndpoint } from '../account/agentSettings';
import { bareHost } from '../nodes/managed';

export function validAlternates(primary: AgentEndpoint, entries: AgentEndpoint[]) {
  const seen = new Set<string>();
  if (entries.length > 63) return false;
  for (const { host, port } of [primary, ...entries]) {
    if (!bareHost(host) || !Number.isInteger(port) || port < 1 || port > 65535) return false;
    const name = host.trim().toLowerCase().replace(/\.$/, '');
    const key = (name.includes(':') ? new URL('https://[' + name + ']').hostname : name) + ':' + port;
    if (seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}

interface Props {
  entries: AgentEndpoint[];
  onChange: (next: AgentEndpoint[]) => void;
  port: number;
  busy: boolean;
  invalid: boolean;
}

export function AgentAlternates({ entries, onChange, port, busy, invalid }: Props) {
  const { t } = useTranslation('settings');
  function update(index: number, patch: Partial<AgentEndpoint>) {
    onChange(entries.map((item, i) => i === index ? { ...item, ...patch } : item));
  }
  function move(from: number, to: number) {
    const next = [...entries];
    const [item] = next.splice(from, 1);
    if (!item || to < 0 || to >= entries.length) return;
    next.splice(to, 0, item);
    onChange(next);
  }
  return <fieldset id="agent-alternates" disabled={busy} className="grid min-w-0 gap-3">
    <legend className="text-sm font-medium">{t('agent.alternates')}</legend>
    <p className="text-sm text-muted-foreground">{t('agent.alternatesHint')}</p>
    {entries.map((item, index) => {
      const id = 'agent-alternate-' + index;
      const number = index + 1;
      return <div key={index} className="grid min-w-0 grid-cols-[minmax(0,1fr)_6rem] items-center gap-2 sm:grid-cols-[minmax(0,1fr)_7rem_auto]">
        <input className="rv-field min-w-0" id={id} dir="ltr" required autoComplete="off" spellCheck={false}
          aria-label={t('agent.alternateHost', { number })} placeholder="agent.example.com"
          value={item.host} onChange={e => update(index, { host: e.target.value })} />
        <input className="rv-field min-w-0" id={id + '-port'} type="number" min={1} max={65535} required
          aria-label={t('agent.alternatePort', { number })} inputMode="numeric"
          value={item.port || ''} onChange={e => update(index, { port: Number(e.target.value) })} />
        <div className="col-span-full flex justify-end gap-1 sm:col-span-1">
          <button className="rv-btn" id={id + '-up'} type="button" disabled={index === 0}
            aria-label={t('agent.up', { number })} onClick={() => move(index, index - 1)}><ArrowUp aria-hidden /></button>
          <button className="rv-btn" id={id + '-down'} type="button" disabled={index === entries.length - 1}
            aria-label={t('agent.down', { number })} onClick={() => move(index, index + 1)}><ArrowDown aria-hidden /></button>
          <button className="rv-btn" id={id + '-remove'} type="button"
            aria-label={t('agent.remove', { number })} onClick={() => onChange(entries.filter((_, i) => i !== index))}><X aria-hidden /></button>
        </div>
      </div>;
    })}
    {invalid && <p role="alert" className="text-sm text-danger">{t('agent.alternatesInvalid')}</p>}
    <button className="rv-btn justify-self-start" id="agent-add-alternate" type="button" disabled={entries.length >= 63}
      onClick={() => onChange([...entries, { host: '', port }])}><Plus aria-hidden />{t('agent.addAlternate')}</button>
  </fieldset>;
}
