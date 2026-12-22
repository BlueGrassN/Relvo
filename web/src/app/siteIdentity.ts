import { createContext, useContext } from 'react';

/** An embedding host can supply its own identity to the navigation and auth shells. */
export interface SiteIdentity {
  name: string;
  icon: string;
}
export const SiteIdentityContext = createContext<SiteIdentity | null>(null);
export const useSiteIdentity = () => useContext(SiteIdentityContext);
export const useSiteName = () => useSiteIdentity()?.name ?? 'Relvo';
