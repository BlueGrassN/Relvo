import { Suspense, type ReactNode } from 'react';
import { useLocation } from 'react-router';
import { PageLoading } from './PageLoading';
import { ErrorBoundary } from './ErrorBoundary';

/** Keep a failed or pending screen local so the rest of the console still works. */
export function RouteBoundary({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  return (
    <ErrorBoundary resetKey={pathname}>
      <Suspense fallback={<PageLoading />}>{children}</Suspense>
    </ErrorBoundary>
  );
}
