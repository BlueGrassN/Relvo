import { useSiteIdentity } from '../../app/siteIdentity';
import { zodResolver } from '@hookform/resolvers/zod';
import { AlertCircle, ArrowRight, CircleHelp, Clock3, LoaderCircle, Mail } from 'lucide-react';
import { useContext, useState } from 'react';
import { LoginExtensionContext } from './loginExtension';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { Link, useLocation, useSearchParams } from 'react-router';
import { z } from 'zod';
import { FormField } from '../../components/shared/FormField';
import { PasswordInput } from '../../components/shared/PasswordInput';
import { LoadingRedirect } from '../../app/PageLoading';
import { AuthLayout } from './AuthLayout';
import { getBootConfig } from '@/lib/boot';
import { loginErrorMessageKey, sanitizeReturnPath, type ErrorMessageKey } from './authApi';
import { useSession } from './useSession';
import { withinPasswordLimit } from './passwordPolicy';

const schema = z.object({
  email: z.string().trim().min(1, 'login.emailRequired').pipe(z.email('login.emailInvalid')),
  password: z.string().min(1, 'login.passwordRequired').refine(withinPasswordLimit, 'login.passwordTooLong'),
});

type LoginFormValues = z.infer<typeof schema>;

interface LoginLocationState {
  from?: unknown;
  expired?: unknown;
}

/**
 * Sign-in page (public route, no shell). Fields mirror the landed
 * `LoginRequest {email, password}` verbatim; submission goes through
 * the landed client (credentialed, CSRF middleware attached by
 * `client.ts`) and errors map by typed code to localized copy — the
 * server's English `message` is never shown as primary text.
 *
 * First-setup seam: the backend has NO init/bootstrap REST endpoint
 * (CLI-only bootstrap, `dto/auth.rs` header), so this page only links
 * to the static instructions page (`SetupPage`) via `login.setupLink`;
 * no setup API call exists to wire here until a contract lands.
 */
export function LoginPage() {
  const siteTitle = useSiteIdentity()?.name ?? getBootConfig().siteTitle?.trim();
  const { t } = useTranslation('auth');
  const { status, login } = useSession();
  const extension = useContext(LoginExtensionContext);
  const [continuation, setContinuation] = useState<unknown>();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const [submitError, setSubmitError] = useState<ErrorMessageKey | null>(null);

  const locationState = (location.state ?? {}) as LoginLocationState;
  const returnPath = sanitizeReturnPath(locationState.from ?? searchParams.get('from'));
  const showExpired =
    locationState.expired === true || searchParams.get('reason') === 'expired';

  const {
    register,
    handleSubmit,
    resetField,
    formState: { errors, isSubmitting },
  } = useForm<LoginFormValues>({
    resolver: zodResolver(schema),
    mode: 'onBlur',
  });

  if (status === 'authenticated') {
    return <LoadingRedirect to={returnPath} replace />;
  }

  const onSubmit = handleSubmit(async (values) => {
    setSubmitError(null);
    try {
      await login({ email: values.email.trim(), password: values.password });
      // Session context flips to authenticated; the guard above redirects.
    } catch (error) {
      if (extension?.accepts(error)) {
        resetField('password');
        setContinuation(error);
      } else {
        setSubmitError(loginErrorMessageKey(error));
      }
    }
  });

  if (extension?.accepts(continuation)) {
    return <AuthLayout title={t('login.title')} description={siteTitle ?? t('login.subtitle')}>
      <extension.Continue failure={continuation} returnPath={returnPath} />
    </AuthLayout>;
  }

  const description = siteTitle && siteTitle !== 'Relvo Console'
    ? t('login.site', { siteTitle })
    : t('login.subtitle');

  return (
    <AuthLayout title={t('login.title')} description={description}>
      {searchParams.get('reason') === 'password-changed' && (
        <p role="status" className="mb-4 rounded-xl bg-surface-elevated p-3">{t('change.success')}</p>
      )}
      {showExpired ? (
        <p role="status" className="mb-4 flex items-center gap-2 rounded-xl bg-surface-elevated p-3">
          <Clock3 size={16} aria-hidden /> {t('session.expired')}
        </p>
      ) : null}

      <form className="flex flex-col gap-5" onSubmit={(event) => void onSubmit(event)} noValidate>
        <FormField id="login-email" label={t('login.email')}
          error={errors.email?.message && t(errors.email.message)}>
          <div className="rv-input-icon">
            <Mail aria-hidden />
            <input
              id="login-email"
              type="email"
              autoComplete="username"
              inputMode="email"
              placeholder="name@example.com"
              disabled={isSubmitting}
              aria-invalid={errors.email ? true : undefined}
              aria-describedby={errors.email ? 'login-email-error' : undefined}
              className="rv-field"
              {...register('email')}
            />
          </div>
        </FormField>
        <FormField id="login-password" label={t('login.password')}
          error={errors.password?.message && t(errors.password.message)}>
          <PasswordInput
            id="login-password"
            autoComplete="current-password"
            placeholder={t('login.passwordRequired')}
            disabled={isSubmitting}
            aria-invalid={errors.password ? true : undefined}
            aria-describedby={errors.password ? 'login-password-error' : undefined}
            {...register('password')}
          />
        </FormField>
        {submitError ? (
          <p role="alert" className="rv-auth-alert rv-enter">
            <AlertCircle aria-hidden /> {t(submitError.key, { ns: submitError.ns })}
          </p>
        ) : null}
        <button type="submit" aria-busy={isSubmitting} disabled={isSubmitting} className="rv-btn rv-primary">
          {isSubmitting ? <LoaderCircle aria-hidden className="animate-spin" /> : null}
          {t(isSubmitting ? 'login.signingIn' : 'login.submit')}
          {isSubmitting ? null : <ArrowRight aria-hidden />}
        </button>
      </form>

      {extension && <extension.Alternative />}
      <footer className="rv-auth-foot">
        <p>{t('login.newHere')} <Link to="/register">{t('login.registerLink')}</Link></p>
        <p className="rv-setup-link">
          <Link to="/setup" className="inline-flex items-center gap-1.5">
            <CircleHelp aria-hidden size={15} /> {t('login.setupLink')}
          </Link>
        </p>
      </footer>
    </AuthLayout>
  );
}
