import { z } from 'zod';
import { MAX_HOPS } from '../routeForm';
import { validAddress, validId, type NamedPath } from './inventory';

const LIMIT = 100;
const identity = z.string().refine(validId);
const name = z.string().min(1).max(64).refine(v => v.trim() === v && !/[\p{Cc}]/u.test(v));
const record = z.strictObject({
  name,
  group: identity,
  pin: z.union([identity, z.literal('')]),
  legs: z.array(z.strictObject({
    nodeId: identity,
    // Preserve a well-formed extension even if this browser currently
    // lacks its provider. inventoryIssue checks live listener admission.
    transport: z.string().regex(/^[a-z][a-z0-9_]{0,31}$/),
    endpoint: z.string().refine(validAddress),
    automatic: z.boolean(),
  })).min(1).max(MAX_HOPS),
});
const templates = z.array(record).max(LIMIT).refine(paths =>
  new Set(paths.map(path => path.name.toLowerCase())).size === paths.length,
);

export function parsePaths(value: unknown): NamedPath[] {
  return templates.parse(value);
}

export function catalogScope(userId?: string, workspaceId?: string): string | null {
  if (!userId || !workspaceId || !validId(userId) || !validId(workspaceId)) return null;
  return userId.toLowerCase() + '.' + workspaceId.toLowerCase();
}

export function nameIssue(value: string, paths: readonly NamedPath[]) {
  if (!name.safeParse(value.trim()).success) return 'errors.name';
  return paths.some(path => path.name.toLowerCase() === value.trim().toLowerCase()) ? 'errors.duplicate' : null;
}
