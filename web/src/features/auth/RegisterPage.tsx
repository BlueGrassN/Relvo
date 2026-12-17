import { ArrowLeft } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { RegistrationForm } from '../account/RegistrationForm';
import { LoadingRedirect } from '../../app/PageLoading';
import { AuthLayout } from './AuthLayout';
import { DEFAULT_RETURN_PATH } from './authApi';
import { useSession } from './useSession';

/** Anonymous account creation only. Access mode and role come from the server. */
export function RegisterPage() {
  const { t } = useTranslation('auth');
  const { status } = useSession();
  if (status === 'authenticated') return <LoadingRedirect to={DEFAULT_RETURN_PATH} replace />;

  return (
    <AuthLayout title={t('register.title')} description={t('register.policy')}>
      <RegistrationForm />
      <footer className="rv-auth-foot">
        <Link to="/login" className="inline-flex items-center gap-1.5">
          <ArrowLeft aria-hidden size={16} /> {t('register.signIn')}
        </Link>
      </footer>
    </AuthLayout>
  );
}
