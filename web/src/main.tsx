import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { RelvoApp } from './app/RelvoApp';
import { readStoredTheme, THEME_ATTRIBUTE } from './app/theme';
import { readStoredSkin, SKIN_ATTRIBUTE } from './app/skins';
import './index.css';

// Keep the standalone font notices in the Community bundle only.
const jakartaLicense = new URL('themes/studio/OFL.txt', import.meta.url).href;
const spaceGroteskLicense = new URL('themes/grid/SpaceGrotesk-LICENSE.txt', import.meta.url).href;

document.documentElement.setAttribute(SKIN_ATTRIBUTE, readStoredSkin());
document.documentElement.setAttribute(THEME_ATTRIBUTE, readStoredTheme());

const rootEl = document.getElementById('root');
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <link rel="license" href={jakartaLicense} title="Plus Jakarta Sans" />
      <link rel="license" href={spaceGroteskLicense} title="Space Grotesk" />
      <RelvoApp />
    </StrictMode>,
  );
}
