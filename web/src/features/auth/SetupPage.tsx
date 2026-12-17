import { ArrowLeft, Terminal } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { AuthLayout } from './AuthLayout';

/** Initial administrator creation is CLI-only. This page never takes credentials. */
export function SetupPage() {
  const { t } = useTranslation('auth');
  return (
    <AuthLayout title={t('setup.title')} description={t('setup.body')}>
      <div className="mb-5 flex items-start gap-3 rounded-xl bg-surface-elevated p-4">
        <Terminal aria-hidden className="shrink-0 text-primary" size={20} />
        <p>{t('setup.cliHint')}</p>
      </div>
      <Link to="/login" className="rv-btn rv-primary">
        <ArrowLeft aria-hidden /> {t('setup.backToLogin')}
      </Link>
    </AuthLayout>
  );
}
