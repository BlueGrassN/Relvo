import { createRoutesPlugin } from '../../app/featureRoutes';
import { PortalHome } from '../portal/PortalHome';
import { WorkspaceRoutes } from './workspace/WorkspaceRoutes';

export const routesPlugin = createRoutesPlugin(WorkspaceRoutes, PortalHome);

export { RoutesPage } from './RoutesPage';
export { RouteWizard } from './RouteWizard';
export { RouteDetailDrawer } from './RouteDetailDrawer';
export { BatchCreate } from './BatchCreate';
export { BillingFormulaPreview } from './BillingFormulaPreview';
export * from './routesApi';
export * from './routeForm';
