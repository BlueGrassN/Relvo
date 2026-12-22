import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Network, RefreshCw, Save } from 'lucide-react';
import { Link, useSearchParams } from 'react-router';
import { useTranslation } from 'react-i18next';
import { isApiClientError } from '../../api/client';
import { FormField } from '../../components/shared/FormField';
import { formatHostPort } from '../../lib/hostPort';
import { checkAgentSettings, saveAgentSettings, useAgentSettings } from '../account/agentSettings';
import { RequestError } from '../account/management/shared';
import { bareHost } from '../nodes/managed';
import type { AgentEndpoint } from '../account/agentSettings';
import { AgentAlternates, validAlternates } from './AgentAlternates';

export function AgentConnectionSettings() {
  const { t } = useTranslation('settings');
  const [params] = useSearchParams();
  const { key, result } = useAgentSettings();
  const client = useQueryClient();
  const initial = result.data;
  const [draftHost, setHost] = useState<string>();
  const [draftPort, setPort] = useState<string>();
  const [draftEntries, setEntries] = useState<AgentEndpoint[]>();
  const [confirmed, setConfirm] = useState<string>();
  const [detection, setDetection] = useState<'found' | 'missing'>();
  const host = draftHost ?? (initial?.host || initial?.suggested_ip || '');
  const port = draftPort ?? String(initial?.port ?? '');
  const entries = draftEntries ?? initial?.alternates ?? [];
  const alternates = entries.map(entry => ({ host: entry.host.trim(), port: entry.port }));
  const address = { host: host.trim(), port: Number(port), alternates };
  const dirty = !initial?.configured || initial.host !== address.host || initial.port !== address.port
    || JSON.stringify(initial.alternates) !== JSON.stringify(alternates);
  const migration = initial?.configured && dirty && JSON.stringify([initial.host, initial.port, initial.alternates, address]);
  const confirm = Boolean(migration && confirmed === migration);
  const hostError = host && !bareHost(host) ? t('agent.invalidHost') : undefined;
  const primaryValid = Boolean(address.host && !hostError && /^\d+$/.test(port) && address.port >= 1 && address.port <= 65535);

  const valid = primaryValid && validAlternates(address, alternates);
  const mutation = useMutation({
    mutationFn: (action: 'save' | 'check') =>
      action === 'save' ? saveAgentSettings(address) : checkAgentSettings(address),
    onSuccess(next, action) {
      if (action !== 'save') return;
      client.setQueryData(key, next);
      setHost(undefined);
      setPort(undefined);
      setEntries(undefined);
      setDetection(undefined);
      setConfirm(undefined);
    },
  });
  const busy = mutation.isPending || result.isFetching;
  function resetFeedback() {
    setDetection(undefined);
    setConfirm(undefined);
    mutation.reset();
  }
  async function detect() {
    resetFeedback();
    const refreshed = await result.refetch();
    const ip = refreshed.isSuccess && refreshed.data.suggested_ip;
    if (ip) setHost(ip);
    setDetection(ip ? 'found' : 'missing');
  }
  const error = mutation.error;
  const issue = isApiClientError(error) && (error.code === 'VALIDATION_FAILED' ? 'agent.invalid'
    : error.code === 'CONFLICT' ? 'agent.conflict' : null);
  return <section className="rv-card" id="agent-settings">
    <header className="rv-card-head">
      <h2><Network aria-hidden />{t('agent.title')}</h2>
      <span className="text-xs text-muted-foreground">{t('agent.tls')}</span>
    </header>
    {result.isError && <div className="account-body">
      <RequestError error={result.error} retry={() => void result.refetch()} />
    </div>}
    {result.isPending && <p className="account-body" role="status">{t('settings.accountSecurity.loading')}</p>}
    {initial && <form className="account-body" onSubmit={event => {
      event.preventDefault();
      if (!dirty || busy || !valid || result.isError) return;
      if (migration && !confirm) setConfirm(migration);
      else mutation.mutate('save');
    }}>
      <p className="text-sm text-muted-foreground">{t('agent.description')}</p>
      <div className="grid gap-4 sm:grid-cols-[minmax(0,2fr)_minmax(9rem,1fr)]">
        <FormField id="agent-host" label={t('agent.host')} error={hostError} hint={t('agent.hostHint')}>
          <div className="flex gap-2">
            <input className="rv-field min-w-0 flex-1" id="agent-host" dir="ltr" required autoComplete="off"
              placeholder="203.0.113.10" value={host} disabled={busy} spellCheck={false}
              aria-invalid={Boolean(hostError)} aria-describedby={hostError ? 'agent-host-error' : 'agent-host-hint'}
              onChange={event => { resetFeedback(); setHost(event.target.value); }} />
            <button type="button" className="rv-btn shrink-0" id="agent-detect" disabled={busy} onClick={() => void detect()}>
              <RefreshCw aria-hidden />{t('agent.detect')}
            </button>
          </div>
        </FormField>
        <FormField id="agent-port" label={t('agent.port')} hint={t('agent.portHint')}>
          <input className="rv-field" id="agent-port" required type="number" min={1} max={65535} inputMode="numeric"
            aria-describedby="agent-port-hint" value={port} disabled={busy}
            onChange={event => { resetFeedback(); setPort(event.target.value); }} />
        </FormField>
      </div>
      <AgentAlternates entries={entries} port={address.port} busy={busy} invalid={primaryValid && !valid}
        onChange={next => { resetFeedback(); setEntries(next); }} />
      {!initial.configured && initial.host && !error &&
        <p role="alert" className="text-sm text-danger">{t('agent.inactive')}</p>}
      {!detection && !initial.configured && !initial.suggested_ip && !host &&
        <p className="text-sm text-muted-foreground">{t('agent.missing')}</p>}
      {detection && <p role="status" className="text-sm">{t('agent.' + detection)}</p>}
      {valid && <p className="text-sm wrap-anywhere">
        {t('agent.preview')} <bdi className="font-mono">{formatHostPort(address.host, address.port)}</bdi>
      </p>}
      {error && (issue ? <p role="alert" className="text-sm text-danger">{t(issue)}</p> : <RequestError error={error} />)}
      {mutation.isSuccess && <p role="status" className="text-sm text-accent">
        {t(mutation.variables === 'save' ? 'agent.saved' : 'agent.checked')}
      </p>}
      {confirm && <p className="text-sm wrap-anywhere" role="alert">{t('agent.migration', {
        current: formatHostPort(initial.host, initial.port),
      })}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" id="agent-check" className="rv-btn" disabled={busy || !valid || result.isError}
          onClick={() => { resetFeedback(); mutation.mutate('check'); }}>{t('agent.check')}</button>
        <button type="submit" className="rv-btn rv-primary" disabled={busy || !valid || !dirty || result.isError}>
          <Save aria-hidden />{t(confirm ? 'agent.confirm' : 'agent.save')}
        </button>
        {dirty && initial.configured && <button className="rv-btn" disabled={busy} type="button"
          onClick={() => { resetFeedback(); setHost(undefined); setPort(undefined); setEntries(undefined); }}>{t('settings.discard')}</button>}
        {params.get('from') === 'nodes' && initial.configured && !dirty &&
          <Link className="rv-btn" to="/nodes?create=1">{t('agent.continue')}</Link>}
      </div>
    </form>}
  </section>;
}
