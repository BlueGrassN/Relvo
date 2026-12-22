import { createContext, type ComponentType } from 'react';
import type { GrantCardProps } from '../routes/QuotaViews';
import type { QuotaGrantResponse, RouteResponse } from '../routes/routesApi';
import type { PortalQuotaRead } from './usePortalQuota';

export interface PortalScope { userId: string; workspaceId: string }
export interface PortalActionProps extends PortalScope {
  onSaved: (route: RouteResponse) => void;
}

export type DatedGrant = QuotaGrantResponse & { time: number; expired: boolean };
export type SelectPolicy = (byExpiry: readonly DatedGrant[]) =>
  | { policyId?: string }
  | { denied: true };

/** Optional presentation and policy hooks. The server validates each write. */
export interface PortalExtension {
  Summary?: ComponentType<PortalScope>;
  Grant?: ComponentType<GrantCardProps>;
  selectPolicy?: SelectPolicy;
  actions?: (input: {
    canCreate: boolean;
    emptyWorkspace: boolean;
    grants: PortalQuotaRead<QuotaGrantResponse>;
  }) => { View: ComponentType<PortalActionProps>; replacesEmpty?: boolean } | undefined;
}

export const PortalExtensionContext = createContext<PortalExtension>({});
