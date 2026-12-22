import type { HopDto, HopWrite, NodeGroupMemberDto, NodeGroupResponse, NodeResponse, RouteResponse } from '../features/routes/routesApi';
import type { MeResponse } from '../features/auth/authApi';
import type { Leg, NamedPath, PathInventory } from '../features/routes/paths/inventory';
import type { HopForm, RouteFormState, TargetForm } from '../features/routes/routeForm';
import { createContext, useContext } from 'react';
import type { ComponentType, ReactNode } from 'react';

export type NavGroup = 'core' | 'operations' | 'system' | 'portal';

export interface RelvoNavItem {
  id: string;
  labelKey: string;
  path: string;
  group: NavGroup;
  /** Extra restrictions also apply to direct links via canOpenPage. */
  availableTo?: (me: MeResponse) => boolean;
  /** Nested actions keep their own title and search entry, but select the parent in navigation. */
  parentId?: string;
  icon?: ComponentType<{ className?: string }>;
  requiredCapability?: string;
}

export interface RelvoRouteEntry {
  path: string;
  element: ReactNode;
  requiredCapability?: string;
}

export interface RelvoWizardSlotProps {
  ruleDraft: Record<string, unknown>;
  onPatchDraft: (patch: Record<string, unknown>) => void;
}

/**
 * Merged `routeWizardSlots` delivered by the shell (`RelvoApp`
 * provides `mergePlugins(...).routeWizardSlots`). Pages hosting
 * the route wizard read this via {@link useRouteWizardSlots} and
 * pass the slots into `RouteWizard`, which binds `ruleDraft` to
 * its real form state — slots are UI-only injections, never a
 * detached draft. Defaults to `[]` outside the shell (fail-closed:
 * no slots render).
 */
export const RouteWizardSlotsContext = createContext<readonly ComponentType<RelvoWizardSlotProps>[]>([]);

/** Merged plugin wizard slots from the shell provider (`[]` when absent). */
export function useRouteWizardSlots(): readonly ComponentType<RelvoWizardSlotProps>[] {
  return useContext(RouteWizardSlotsContext);
}

export interface RouteTargetEditorProps {
  form: RouteFormState;
  errors: Record<string, string>;
  onPatch: (patch: { targets: TargetForm[] }) => void;
}

/** An optional editor owns validation of target lists in the operator wizard.
 * The shell still validates every destination and constructs the wire payload. */
export interface RouteTargetEditor {
  requiredCapability?: string;
  Editor: ComponentType<RouteTargetEditorProps>;
  validateMultiple: (form: RouteFormState) => Record<string, string>;
  portSpanLimit?: (form: RouteFormState) => number;
}

export const RouteTargetContext = createContext<RouteTargetEditor | undefined>(undefined);

export function useRouteTargetEditor(variant: 'portal' | 'admin') {
  const extension = useContext(RouteTargetContext);
  return variant === 'admin' ? extension : undefined;
}

/** Optional per-hop editor. Only registered codecs may project extra wire fields. */
export interface RouteHopEditor {
  BatchExit?: ComponentType<{ active: boolean; onChange: (active: boolean) => void }>;
  measurementOptions?: (rule: RouteResponse, nodes: ReadonlyMap<string, NodeResponse>, entries: string[],
    endToEnd: boolean) => import('../features/nodes/diag/edges').Edge[] | undefined;
  acceptsVerifier?: (hop: HopDto, nodeId: string) => boolean;
  read: (wire: HopDto) => unknown;
  write: (hop: HopForm, index: number) => HopWrite;
  group: (extension: unknown) => string | undefined;
  issue: (form: RouteFormState, inventory: PathInventory, initial?: RouteResponse | null) => string | null;
  Launch: ComponentType<{ form: RouteFormState; onChange: (hops: HopForm[]) => void }>;
  Fields: ComponentType<{
    form: RouteFormState; inventory: PathInventory; index: number; onChange: (next: HopForm) => void;
  }>;
}

interface PathEditorProps {
  inventory: PathInventory;
  onChange: (legs: Leg[]) => void;
}

/** A registered editor can own an entire operator path. The shell always
 * checks workspace scope, enrollment, loops, and the common payload fields. */
export interface RoutePathEditor {
  Impact?: ComponentType;
  hop?: RouteHopEditor;
  Details?: ComponentType<{ route: RouteResponse; nodes: readonly NodeResponse[]; groups: readonly NodeGroupResponse[] }>;
  membership?: {
    validate: (row: NodeGroupMemberDto) => string | null;
    priority: (backup: boolean) => number;
    hintKey: string;
  };
  scheme: string;
  requiredCapability?: string;
  Toggle: ComponentType<PathEditorProps & { form: RouteFormState }>;
  Fields: ComponentType<PathEditorProps & { path: NamedPath }>;
  Summary: ComponentType<{ names: string[] }>;
  Preview: ComponentType<{ names: (string | undefined)[] }>;
  formIssue: (form: RouteFormState) => string | null;
  inventoryIssue: (path: NamedPath, inventory: PathInventory) => string | null;
  billingHops: (hops: readonly HopForm[]) => readonly HopForm[];
}

export const RoutePathContext = createContext<Pick<PathInventory, 'pathEditor' | 'maxHops'>>({});

export function useRoutePathOptions() {
  return useContext(RoutePathContext);
}

/** Extra mTLS transports apply only to an explicitly registered single hop. */
export interface RouteTransport {
  scheme: string;
  label: string;
  carrier: 'TCP' | 'UDP';
  supportsUdp?: boolean;
  supportsReverse?: boolean;
  requiredCapability?: string;
}

export const RouteTransportContext = createContext<readonly RouteTransport[]>([]);

export function useRouteTransports() {
  return useContext(RouteTransportContext);
}

export interface RelvoPlugin {
  id: string;
  navItems?: RelvoNavItem[];
  routes?: RelvoRouteEntry[];
  routeTransports?: readonly RouteTransport[];
  routeTargetEditor?: RouteTargetEditor;
  routePathEditor?: RoutePathEditor;
  routeHopLimit?: (capabilities: readonly string[]) => number;
  routeWizardSlots?: ComponentType<RelvoWizardSlotProps>[];
  /** Site-wide extensions are only shown to security administrators. */
  settingsPanels?: ComponentType[];
  /** Personal security and profile extensions for any signed-in user. */
  accountPanels?: ComponentType[];
}

/**
 * A plugin nav item / route is visible only when it declares no
 * `requiredCapability`, or when the host granted exactly that capability.
 * Filtering happens here (fail-closed for ungranted capabilities) so every
 * consumer of {@link mergePlugins} inherits the same rule.
 */
export function hasRequiredCapability(
  requiredCapability: string | undefined,
  grantedCapabilities: readonly string[] = [],
): boolean {
  return requiredCapability === undefined || grantedCapabilities.includes(requiredCapability);
}

export interface RelvoNavGroup {
  group: NavGroup;
  items: RelvoNavItem[];
}

/** Group nav items by `group`, preserving first-appearance group order. */
export function groupNavItems(navItems: RelvoNavItem[]): RelvoNavGroup[] {
  const groups: RelvoNavGroup[] = [];
  for (const item of navItems) {
    const existing = groups.find((entry) => entry.group === item.group);
    if (existing) {
      existing.items.push(item);
    } else {
      groups.push({ group: item.group, items: [item] });
    }
  }
  return groups;
}

function extensionScheme(scheme: string) {
  return /^[a-z][a-z0-9_]{0,31}$/.test(scheme) && !['raw', 'tls', 'wss', 'cdn_wss', 'prototype', 'constructor'].includes(scheme);
}

export function mergePlugins(
  plugins: RelvoPlugin[],
  grantedCapabilities: readonly string[] = [],
): {
  navItems: RelvoNavItem[];
  routes: RelvoRouteEntry[];
  routeTransports: RouteTransport[];
  routeTargetEditor?: RouteTargetEditor;
  routePathEditor?: RoutePathEditor;
  routeHopLimit?: number;
  routeWizardSlots: ComponentType<RelvoWizardSlotProps>[];
  settingsPanels: ComponentType[];
  accountPanels: ComponentType[];
} {
  const routePathEditor = plugins.map(p => p.routePathEditor)
    .find(editor => editor && extensionScheme(editor.scheme) && hasRequiredCapability(editor.requiredCapability, grantedCapabilities));
  return {
    routePathEditor,
    routeHopLimit: plugins.find(p => p.routeHopLimit)?.routeHopLimit?.(grantedCapabilities),
    navItems: plugins
      .flatMap((p) => p.navItems ?? [])
      .filter((item) => hasRequiredCapability(item.requiredCapability, grantedCapabilities)),
    routes: plugins
      .flatMap((p) => p.routes ?? [])
      .filter((route) => hasRequiredCapability(route.requiredCapability, grantedCapabilities)),
    routeTransports: plugins.flatMap(p => p.routeTransports ?? [])
      .filter(({ scheme, requiredCapability }) => hasRequiredCapability(requiredCapability, grantedCapabilities)
        && extensionScheme(scheme) && scheme !== routePathEditor?.scheme)
      .filter(({ scheme }, i, all) => i === all.findIndex(v => v.scheme === scheme)),
    routeTargetEditor: plugins.map(p => p.routeTargetEditor)
      .find(editor => editor && hasRequiredCapability(editor.requiredCapability, grantedCapabilities)),
    routeWizardSlots: plugins.flatMap((p) => p.routeWizardSlots ?? []),
    settingsPanels: plugins.flatMap((p) => p.settingsPanels ?? []),
    accountPanels: plugins.flatMap((p) => p.accountPanels ?? []),
  };
}

/**
 * Dedupe plugins by `id`: the LAST registration wins (a host-supplied
 * plugin replaces a same-id first-party default) while first-appearance
 * order is preserved in the result. Prevents duplicate nav items /
 * routes when the host registers a feature plugin the shell already
 * bundles by default.
 */
export function dedupePluginsById(plugins: readonly RelvoPlugin[]): RelvoPlugin[] {
  const byId = new Map<string, RelvoPlugin>();
  for (const plugin of plugins) byId.set(plugin.id, plugin);
  return [...byId.values()];
}
