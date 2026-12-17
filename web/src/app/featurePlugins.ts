import { lazy } from 'react';
import {
  createBackupPlugin,
  createImportPlugin,
  createNodesPlugin,
  createRoutesPlugin,
  createStatusPlugin,
} from './featureRoutes';
import type { RelvoPlugin } from './plugins';

// Import individual screens here, not feature indexes. Indexes also export
// synchronous components and would pull their dependencies into the login page.
export const FEATURE_PLUGINS: readonly RelvoPlugin[] = [
  createNodesPlugin(
    lazy(() => import('../features/nodes/NodesPage').then(m => ({ default: m.NodesPage }))),
    lazy(() => import('../features/nodes/diag/DiagPage').then(m => ({ default: m.DiagPage }))),
  ),
  createRoutesPlugin(
    lazy(() => import('../features/routes/workspace/WorkspaceRoutes').then(m => ({ default: m.WorkspaceRoutes }))),
    lazy(() => import('../features/portal/PortalHome').then(m => ({ default: m.PortalHome }))),
  ),
  createBackupPlugin(lazy(() => import('../features/backup/BackupPage').then(m => ({ default: m.BackupPage })))),
  createImportPlugin(lazy(() => import('../features/import/ImportPage').then(m => ({ default: m.ImportPage })))),
  createStatusPlugin(lazy(() => import('../features/status/StatusPage').then(m => ({ default: m.StatusPage })))),
];
