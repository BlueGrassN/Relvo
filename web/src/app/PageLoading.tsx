import { LoaderCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Navigate, type NavigateProps } from 'react-router';
import { Brand } from '../components/shared/Brand';

/** Keep the wordmark in the same place as the session, shell and page resolve.
 * The underlying navigation stays usable when only the content is pending. */
export function PageLoading() {
  const { t } = useTranslation('common');
  return (
    <div className="rv-empty rv-boot pointer-events-none fixed inset-0 font-sans leading-[1.55]" role="status">
      <Brand />
      <p className="mt-2 flex items-center gap-2 text-muted-foreground">
        <LoaderCircle aria-hidden size={16} className="motion-safe:animate-spin" />
        {t('app.loading')}
      </p>
    </div>
  );
}

/** Navigate runs after render. Keep the loading screen through that frame. */
export function LoadingRedirect(props: NavigateProps) {
  return <><PageLoading /><Navigate {...props} /></>;
}
