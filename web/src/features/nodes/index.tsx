import { createNodesPlugin } from '../../app/featureRoutes';
import { DiagPage } from './diag/DiagPage';
import { NodesPage } from './NodesPage';

export const nodesPlugin = createNodesPlugin(NodesPage, DiagPage);

export { NodesPage } from './NodesPage';
export { DiagPage } from './diag/DiagPage';
