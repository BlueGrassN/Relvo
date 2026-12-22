import { createContext, type ComponentType } from 'react';

/** Embeddings can offer another sign-in method or continue a pending login.
 * The shell passes only a server error and an already checked return path. */
export interface LoginExtension {
  Alternative: ComponentType;
  accepts: (failure: unknown) => boolean;
  Continue: ComponentType<{ failure: unknown; returnPath: string }>;
}

export const LoginExtensionContext = createContext<LoginExtension | null>(null);
