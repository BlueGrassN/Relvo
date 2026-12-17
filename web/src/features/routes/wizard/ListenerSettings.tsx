import { SlidersHorizontal } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

export function ListenerSettings({ compact, invalid, children }: { compact: boolean; invalid: boolean; children: ReactNode }) {
  const { t } = useTranslation('routes');
  if (!compact) return children;
  return (
    <details className="rt-fold rt-listener" open={invalid || undefined}>
      <summary><SlidersHorizontal size={17} aria-hidden />{t('wizard.listener')}</summary>
      <div className="space-y-3">{children}</div>
    </details>
  );
}
