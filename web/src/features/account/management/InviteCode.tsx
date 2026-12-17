import { Check, Copy } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

export function CopyValue({ label, value, secret }: { label: string; value: string; secret?: boolean }) {
  const { t } = useTranslation('settings');
  const [copy, setCopy] = useState<'idle' | 'copied' | 'error'>('idle');
  const copyValue = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopy('copied');
    } catch {
      setCopy('error');
    }
  };
  return (
    <div className="rounded-xl bg-primary/5 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium">{label}</p>
        <button type="button" className="rv-btn" onClick={() => void copyValue()}>
          {copy === 'copied' ? <Check aria-hidden /> : <Copy aria-hidden />}
          <span aria-live="polite">
            {copy === 'copied' ? t('settings.accountSecurity.copied') : t('users.copy', { label })}
          </span>
        </button>
      </div>
      <code tabIndex={0} translate="no" dir="ltr" ref={el => { if (secret) el?.focus(); }}
        className="mt-2 block select-all break-all rounded-lg border border-primary/20 bg-surface p-3">{value}</code>
      {copy === 'error' && <p className="text-danger" role="alert">{t('settings.accountSecurity.copyError')}</p>}
    </div>
  );
}

export function InviteCode({ code, expires, id }: { code: string; expires: string; id: string }) {
  const { t } = useTranslation('settings');
  return (
    <div className="rv-enter space-y-2">
      <p role="status" className="font-medium">{t('settings.accountSecurity.inviteCodeOnce')}</p>
      <CopyValue value={code} label={t('users.inviteCode')} secret />
      <p className="text-xs text-muted-foreground">
        {t('users.record', { id: id.slice(0, 8) })} · {t('settings.accountSecurity.expiresAt')} · {expires}
      </p>
    </div>
  );
}
