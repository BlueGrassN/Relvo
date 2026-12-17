import type { RouteObject } from 'react-router';
import { LoginPage } from './LoginPage';
import { RegisterPage } from './RegisterPage';
import { SetupPage } from './SetupPage';

/** Standalone auth screens; the shell and account security stay guarded. */
export const PUBLIC_AUTH_ROUTES = [
  { path: '/login', Component: LoginPage },
  { path: '/register', Component: RegisterPage },
  { path: '/setup', Component: SetupPage },
] satisfies RouteObject[];
