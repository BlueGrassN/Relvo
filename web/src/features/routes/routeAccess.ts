import type { RouteManagement } from './routesApi';

interface RoutePlan {
  management?: RouteManagement;
  hops?: readonly unknown[];
  targets?: readonly unknown[];
}

/** A normal direct route has targets. An explicit pair of empty arrays
 * means the server withheld the plan. Management and visibility are separate. */
export function isPathWithheld(rule?: RoutePlan) {
  return Array.isArray(rule?.hops) && rule.hops.length === 0
    && Array.isArray(rule.targets) && rule.targets.length === 0;
}

/** Never infer write access from an unavailable plan or an unknown state. */
export function ruleManagement(rule?: RoutePlan): NonNullable<RouteManagement> | undefined {
  const value = rule?.management;
  if (value === 'released' || value === 'unavailable' || value === 'managed') return value;
  if (value != null || isPathWithheld(rule)) return 'managed';
  return undefined;
}

export function canToggleRule(rule: RoutePlan & { lifecycle_state: string }): boolean {
  const access = ruleManagement(rule);
  if (rule.lifecycle_state === 'active') return !access || access === 'unavailable';
  return rule.lifecycle_state === 'suspended' && !access;
}
