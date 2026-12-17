import { Component, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';

interface ErrorBoundaryProps {
  children: ReactNode;
  /** When this changes (route change), a tripped boundary resets. */
  resetKey?: string;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

function ErrorFallback() {
  const { t } = useTranslation('common');
  return (
    <div className="flex min-h-[50vh] items-center justify-center px-4">
      <div className="space-y-4 text-center">
        <p role="alert" className="text-base font-medium text-foreground">
          {t('errors.generic')}
        </p>
        <div className="flex items-center justify-center gap-3 text-sm">
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="rv-btn"
          >
            {t('actions.reload')}
          </button>
          <Link
            to="/"
            className="rv-btn rv-primary"
          >
            {t('nav.home')}
          </Link>
        </div>
      </div>
    </div>
  );
}

/**
 * Render-error boundary around the routed shell. The fallback shows
 * only localized copy — never a raw error message, stack, or
 * request id (support correlation stays in typed errors/logs).
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false });
    }
  }

  render(): ReactNode {
    if (this.state.hasError) return <ErrorFallback />;
    return this.props.children;
  }
}
