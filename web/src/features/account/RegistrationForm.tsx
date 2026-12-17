import { useId, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowRight, LoaderCircle, Mail, Ticket } from 'lucide-react';
import { PasswordInput } from '../../components/shared/PasswordInput';
import { FormField } from '../../components/shared/FormField';
import { errorMessageKey, type ErrorMessageKey } from '../auth/authApi';
import { MIN_PASSWORD_CHARS, validNewPassword } from '../auth/passwordPolicy';
import type { RegisterResponse } from './api';
import { registrationErrorMessageKey, submitRegistration } from './registration';

interface AdminForm {
  mode: 'open' | 'invite_only';
  cancel: () => void;
  setBusy: (busy: boolean) => void;
  generate: () => Promise<string>;
  success: (account: RegisterResponse) => void;
}

type Notice = { kind: 'created'; email: string } | { kind: 'error'; message: ErrorMessageKey };

export function RegistrationForm({ admin }: { admin?: AdminForm }) {
  const { t } = useTranslation('auth');
  const id = useId();
  const emailId = id + '-email';
  const passwordId = id + '-password';
  const inviteId = id + '-invite';
  const required = admin?.mode === 'invite_only';
  const submitting = useRef(false);
  const [pending, setPending] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [inviteCode, setInviteCode] = useState('');
  const [notice, setNotice] = useState<Notice | null>(null);

  function busy(value: boolean) {
    submitting.current = value;
    setPending(value);
    admin?.setBusy(value);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current || (required && !inviteCode.trim())) return;
    if (!validNewPassword(password)) {
      setNotice({ kind: 'error', message: { ns: 'auth', key: 'register.passwordHint' } });
      return;
    }
    busy(true);
    setNotice(null);
    try {
      // Never enqueue or retry a registration that may consume an invite.
      const account = await submitRegistration(email, password, inviteCode);
      setEmail('');
      if (admin) admin.success(account);
      else setNotice({ kind: 'created', email: account.email });
    } catch (error) {
      setNotice({ kind: 'error', message: registrationErrorMessageKey(error) });
    } finally {
      setPassword('');
      setInviteCode('');
      busy(false);
    }
  }

  async function fillCode() {
    if (!required || submitting.current || !admin?.generate) return;
    busy(true);
    setNotice(null);
    try {
      setInviteCode(await admin.generate());
    } catch (error) {
      setNotice({ kind: 'error', message: errorMessageKey(error) });
    } finally {
      busy(false);
    }
  }

  return (
    <form className={admin ? 'rv-panel-form' : 'space-y-4'} onSubmit={(event) => void onSubmit(event)}>
      <div className={admin ? 'rv-panel-body space-y-4' : 'space-y-4'}>
        {admin && <p className="text-muted-foreground">{t('settings:settings.accountSecurity.registerNote')}</p>}
        <FormField id={emailId} label={t('login.email')}>
          <div className="rv-input-icon">
            <Mail aria-hidden />
            <input id={emailId} data-initial-focus type="email" inputMode="email" autoComplete={admin ? 'off' : 'email'}
              required maxLength={254} className="rv-field" value={email}
              placeholder="name@example.com" disabled={pending} onChange={(event) => setEmail(event.target.value)} />
          </div>
        </FormField>
        <FormField id={passwordId} label={t('login.password')} hint={t('register.passwordHint')}>
          <PasswordInput id={passwordId} autoComplete="new-password"
            required minLength={MIN_PASSWORD_CHARS}
            aria-describedby={passwordId + '-hint'} value={password}
            disabled={pending} onChange={(event) => setPassword(event.target.value)} />
        </FormField>
        {(!admin || required) && <FormField id={inviteId}
          label={required ? t('settings:users.inviteCode') : t('register.invite')}
          hint={required ? t('settings:users.codeHint') : undefined}>
          <div className="flex flex-wrap items-center gap-2">
            <div className="rv-input-icon min-w-0 flex-1">
              <Ticket aria-hidden />
              <input id={inviteId} type="text" autoComplete="off" autoCapitalize="none" spellCheck={false}
                className="rv-field" value={inviteCode} disabled={pending} required={required}
                aria-describedby={required ? inviteId + '-hint' : undefined}
                onChange={(event) => setInviteCode(event.target.value)} />
            </div>
            {required && <button type="button" className="rv-btn" disabled={pending || Boolean(inviteCode.trim())}
              onClick={() => void fillCode()}>{t('settings:users.fillCode')}</button>}
          </div>
        </FormField>}
        {notice?.kind === 'created' ? (
          <p role="status" className="rv-enter wrap-anywhere text-sm text-accent">
            {t('register.created', { email: notice.email })}
          </p>
        ) : null}
        {notice?.kind === 'error' ? (
          <p role="alert" className="rv-enter text-sm text-danger">
            {t(notice.message.key, { ns: notice.message.ns })}
          </p>
        ) : null}
      </div>
      <div className={admin ? 'rv-panel-foot' : undefined}>
        {admin && <button type="button" className="rv-btn" disabled={pending}
          onClick={admin.cancel}>{t('common:actions.cancel')}</button>}
        <button type="submit" aria-busy={pending} disabled={pending}
          className={admin ? 'rv-btn rv-primary' : 'rv-btn rv-primary w-full'}>
          {t(pending ? 'register.submitting' : 'register.submit')}
          {pending ? <LoaderCircle className="animate-spin" aria-hidden /> : <ArrowRight aria-hidden />}
        </button>
      </div>
    </form>
  );
}
