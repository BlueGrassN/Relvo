import { LoadingRedirect, PageLoading } from '../../app/PageLoading';
import { Brand } from '../../components/shared/Brand';
import { useTranslation } from 'react-i18next';
import { Outlet, useLocation } from 'react-router';
import { DEFAULT_RETURN_PATH, errorMessageKey, sanitizeReturnPath } from './authApi';
import { useSession } from './useSession';

/**
 * Protected-layout gate: loading splash → shell, unauthenticated →
 * `/login` preserving the intended return path in router state.
 * A 401 after a previously live session is marked `expired` so the
 * login page can show the session-expired notice; a first-visit 401
 * redirects silently.
 */
export function AuthGuard() {
  const { t } = useTranslation();
  const { status, hasHadSession, error } = useSession();
  const location = useLocation();

  if (status === 'loading') return <PageLoading />;

  if (status === 'unauthenticated') {
    const from = sanitizeReturnPath(`${location.pathname}${location.search}`);
    return (
      <LoadingRedirect
        to="/login"
        replace
        state={{
          from: from === '/login' ? DEFAULT_RETURN_PATH : from,
          expired: hasHadSession,
        }}
      />
    );
  }

  if (status === 'error') {
    // Non-401 boot failure (500/network): NOT an unauthenticated redirect —
    // surface the localized failure and let the user retry via reload.
    const mapped = errorMessageKey(error);
    return (
      <div className="flex min-h-screen items-center justify-center bg-background px-4 text-foreground">
        <div className="rv-card rv-enter space-y-5 p-8 text-center">
          <Brand />
          <p role="alert" className="text-sm text-danger">
            {t(mapped.key, { ns: mapped.ns })}
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="rv-btn rv-primary"
          >
            {t('actions.reload')}
          </button>
        </div>
      </div>
    );
  }

  return <Outlet />;
}
