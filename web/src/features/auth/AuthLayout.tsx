import { ThemeContext } from '../../app/theme';
import Stack from '../../themes/studio/Stack';
import { OrbitGlobe } from '../dashboard/OrbitGlobe';
import { useContext, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { AppearanceTools } from '../../components/shared/AppearanceTools';
import { Brand } from '../../components/shared/Brand';
import { RelayIllustration } from './RelayIllustration';

interface AuthLayoutProps {
  title: string;
  description: string;
  children: ReactNode;
}

export function AuthLayout({ title, description, children }: AuthLayoutProps) {
  const theme = useContext(ThemeContext);
  const skin = theme?.skin;
  const { t } = useTranslation('auth');
  return (
    <div className="rv-auth">
      <header className="rv-auth-tools">
        <Brand />
        <AppearanceTools />
      </header>
      <div className="rv-auth-art">
        <Brand inverse={skin !== 'studio' && skin !== 'orbit'} />
        {skin === 'studio' ? <Stack className="rv-auth-stack" /> :
          skin === 'orbit' ? <OrbitGlobe dark={theme?.theme === 'dark'} nodes={[]} open={() => {}} /> :
          skin !== 'coast' && <RelayIllustration />}
        <div className="rv-auth-caption">{t('consoleName')}</div>
      </div>
      <main className="rv-auth-body">
        <div className="rv-auth-panel rv-enter">
          <header>
            <h1>{title}</h1>
            <p>{description}</p>
          </header>
          {children}
        </div>
      </main>
    </div>
  );
}
