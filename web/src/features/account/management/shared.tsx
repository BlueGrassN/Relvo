import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useSession } from '../../auth/useSession';
import { errorMessageKey } from '../../auth/authApi';
import { canManageSecurity } from '../../auth/access';
import { getSecuritySettings } from '../api';

export function settingsKey(userId?: string) {
  return ['account', 'security-settings', userId] as const;
}

export function useSecuritySettings() {
  const { me } = useSession();
  return useQuery({
    queryKey: settingsKey(me?.user_id),
    queryFn: getSecuritySettings,
    enabled: Boolean(me?.user_id && canManageSecurity(me)),
    staleTime: 15_000,
    retry: false,
  });
}

export function RequestError({ error, retry }: { error: unknown; retry?: () => void }) {
  const { t } = useTranslation('common');
  const mapped = errorMessageKey(error);
  return (
    <p role="alert" className="flex flex-wrap items-center gap-2 text-sm text-danger">
      {t(mapped.key, { ns: mapped.ns })}
      {retry && <button className="rv-btn" type="button" onClick={retry}>{t('actions.refresh')}</button>}
    </p>
  );
}

export function formatWhen(iso: string, locale: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

// Session and invitation endpoints have limit+offset but no total count.
// Fetch one look-ahead record to avoid an extra empty page at exact multiples.
export const pageSize = 10;

export function Pager({ offset, length, change }: {
  offset: number; length: number; change: (offset: number) => void;
}) {
  const { t } = useTranslation('common');
  if (!offset && length <= pageSize) return null;
  return (
    <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
      <button type="button" className="rv-btn" disabled={!offset}
        onClick={() => change(offset - pageSize)}>{t('table.previousPage')}</button>
      <span>{offset / pageSize + 1}</span>
      <button type="button" className="rv-btn" disabled={length <= pageSize || offset >= 100_000}
        onClick={() => change(offset + pageSize)}>{t('table.nextPage')}</button>
    </div>
  );
}
