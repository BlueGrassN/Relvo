import { createContext, type ComponentType } from 'react';
import type { RouteResponse } from '../routes/routesApi';

export interface PersonalRouteProps {
  userId: string;
  workspaceId: string;
  hasPlan: boolean;
  onSaved: (route: RouteResponse) => void;
}

/** Optional plan-specific creation flow, separate from the general route editor. */
export const PersonalRouteContext = createContext<ComponentType<PersonalRouteProps> | null>(null);
