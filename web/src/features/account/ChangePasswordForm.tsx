import { useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ChevronDown, KeyRound } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useHref } from 'react-router';
import { PasswordInput } from '../../components/shared/PasswordInput';
import { isUnauthorizedError, type ErrorMessageKey } from '../auth/authApi';
import { changePassword, passwordError, passwordIssue } from './changePassword';

export function ChangePasswordForm({ userId }: { userId: string }) {
  const { t } = useTranslation('auth');
  const client = useQueryClient();
  const login = useHref('/login');
  const active = useRef<'idle' | 'pending' | 'dismissed'>('idle');
  const currentInput = useRef<HTMLInputElement>(null);
  const [visibilityKey, setVisibilityKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ErrorMessageKey | null>(null);

  useLayoutEffect(() => {
    if (!busy && error?.key === 'change.currentInvalid') currentInput.current?.focus();
  }, [busy, error]);

  function signIn(reason: 'password-changed' | 'expired') {
    client.clear();
    window.location.replace(login + '?reason=' + reason);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (active.current !== 'idle') return;
    const form = event.currentTarget;
    const field = (name: string) => form.elements.namedItem(name) as HTMLInputElement;
    const current = field('current').value;
    const next = field('next').value;
    const issue = passwordIssue(current, next, field('confirm').value);
    if (issue) {
      setError({ ns: 'auth', key: 'change.' + issue });
      field(issue === 'currentInvalid' ? 'current' : issue === 'newInvalid' ? 'next' : 'confirm').focus();
      return;
    }
    active.current = 'pending';
    setBusy(true);
    setVisibilityKey(key => key + 1);
    setError(null);
    try {
      const result = await changePassword(userId, current, next);
      if (result === 'changed' || result === 'switch') {
        form.reset();
        if (result === 'changed') signIn('password-changed');
        else window.location.reload();
      } else if (active.current === 'pending') {
        setError({ ns: 'auth', key: 'change.unknown' });
      }
    } catch (cause) {
      if (isUnauthorizedError(cause)) {
        form.reset();
        signIn('expired');
      } else if (active.current === 'pending') {
        const message = passwordError(cause);
        if (message.key === 'change.currentInvalid') field('current').value = '';
        setError(message);
      }
    } finally {
      setBusy(false);
      active.current = 'idle';
    }
  }

  return <details className="account-channel" id="account-password" onToggle={(event) => {
    if (!event.currentTarget.open) {
      if (active.current === 'pending') active.current = 'dismissed';
      event.currentTarget.querySelector('form')?.reset();
      setVisibilityKey(key => key + 1);
      setError(null);
    }
  }}>
    <summary><KeyRound size={18} aria-hidden />{t('change.title')}<ChevronDown className="ml-auto" size={17} aria-hidden /></summary>
    <form id="change-password" className="account-body" method="post" noValidate onSubmit={submit}
      onInput={() => setError(null)}>
      <p id="password-rules" className="text-sm text-muted-foreground">{t('change.hint')}</p>
      <div className="grid gap-3 lg:grid-cols-3">
        {(['current', 'next', 'confirm'] as const).map(name => (
          <div key={name}>
            <label className="rv-label" htmlFor={'password-' + name}>{t('change.' + name)}</label>
            <PasswordInput visibilityKey={visibilityKey} ref={name === 'current' ? currentInput : undefined}
              id={'password-' + name} name={name} disabled={busy} required
              autoComplete={name === 'current' ? 'current-password' : 'new-password'} aria-describedby="password-rules" />
          </div>
        ))}
      </div>
      {error && <p role="alert" className="text-sm text-danger">{t(error.key, { ns: error.ns })}</p>}
      <button className="rv-btn rv-primary" type="submit" disabled={busy} aria-busy={busy}>
        {t(busy ? 'change.saving' : 'change.submit')}
      </button>
    </form>
  </details>;
}
