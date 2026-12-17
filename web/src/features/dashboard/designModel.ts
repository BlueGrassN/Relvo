import { createContext } from 'react';
import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import zhCommon from '../../locales/zh/common.json';
import type { NodeRow, RouteRow } from './dashboardApi';
import type { RouteRollupRow } from './aggregate';

export interface DesignActions {
  page: string;
  title: string;
  nav: [string, string, LucideIcon][];
  go: (page: string) => void;
  open: (action: string, item?: { id: string }) => void;
  zh: boolean;
  admin: boolean;
  dark: boolean;
  connected: boolean;
  toggleTheme: () => void;
  userName: string;
}
export interface DesignFrameProps extends DesignActions {
  targets: Record<string, string>;
  children: ReactNode;
}

const fullNavNames: Record<string, string> = {
  home: zhCommon.nav.dashboard, nodes: zhCommon.nav.nodes, rules: zhCommon.nav.routes,
  users: zhCommon.nav.users, diag: zhCommon.nav.diag, status: zhCommon.nav.status,
  traffic: zhCommon.studio.trafficAnalysis, events: zhCommon.studio.eventLog, settings: zhCommon.nav.settings,
};

export function navButtonProps(id: string, label: string, zh: boolean) {
  const title = zh ? fullNavNames[id] ?? label : label;
  return { 'data-page': id, 'aria-label': title, title };
}

export interface DesignNode extends NodeRow {
  online: boolean;
  city?: string;
  code?: string;
  country_code?: string;
  provider?: string | null;
  latitude?: number;
  longitude?: number;
  traffic: number | null;
  latency: number | null;
  load: number | null;
  mbps: number | null;
  hourlyMbps: number | null;
}
export interface DesignRule extends RouteRow {
  enabled: boolean;
  name: string;
  port: number;
  protocol: string;
  target: string;
  node: string;
}
export type DesignPeriod = '1H' | '6H' | '24H' | '7D';
export type DesignState = 'pending' | 'ready' | 'error';
export interface DesignDashboardProps extends DesignActions {
  nodes: DesignNode[];
  rules: DesignRule[];
  connections: number | null;
  tcp: number | null;
  udp: number | null;
  history: number[];
  monthly: { down: number; up: number } | null;
  daily: readonly RouteRollupRow[];
  period: DesignPeriod;
  setPeriod: (period: DesignPeriod) => void;
  rates: { time: number; down: number; up: number }[];
  asOf: number;
  chartState: DesignState;
  nodeState: DesignState;
  routeState: DesignState;
  retry: () => void;
  activities: { id: number; at: number; label: string }[];
}

export const DesignContext = createContext<(DesignActions & Pick<DesignDashboardProps, 'activities'>) | null>(null);
