import { createElement, type ComponentType } from 'react';
import type { RelvoPlugin } from './plugins';

// Hosts can import a feature directly for synchronous rendering. The browser
// shell supplies lazy components to exactly the same route and navigation map.
export function createNodesPlugin(NodesPage: ComponentType, DiagPage: ComponentType): RelvoPlugin {
  return {
    id: 'nodes',
    routes: [
      { path: '/nodes', element: createElement(NodesPage) },
      { path: '/diag', element: createElement(DiagPage) },
    ],
  };
}

export function createRoutesPlugin(RoutesPage: ComponentType, PortalHome: ComponentType): RelvoPlugin {
  return {
    id: 'routes',
    navItems: [
      { id: 'portal-home', labelKey: 'nav.routes', path: '/portal', group: 'portal' },
    ],
    routes: [
      { path: '/routes', element: createElement(RoutesPage) },
      { path: '/portal', element: createElement(PortalHome) },
    ],
  };
}

export function createBackupPlugin(BackupPage: ComponentType): RelvoPlugin {
  return { id: 'backup', routes: [{ path: '/backup', element: createElement(BackupPage) }] };
}

export function createImportPlugin(ImportPage: ComponentType): RelvoPlugin {
  return { id: 'import', routes: [{ path: '/import', element: createElement(ImportPage) }] };
}

export function createStatusPlugin(StatusPage: ComponentType): RelvoPlugin {
  return { id: 'status', routes: [{ path: '/status', element: createElement(StatusPage) }] };
}
