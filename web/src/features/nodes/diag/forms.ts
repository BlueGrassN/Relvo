import { z } from 'zod';
import { hasRequiredCapability } from '../../../app/plugins';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Translate = (key: string) => string;

function intInRange(min: number, max: number, message: string) {
  return z.string().trim().refine((v) => {
    if (!/^\d+$/.test(v)) return false;
    const n = Number(v);
    return n >= min && n <= max;
  }, message);
}

export function segmentFormSchema(t: Translate) {
  return z.object({
    ruleId: z.string().trim().refine((v) => UUID_RE.test(v), t('validation.ruleIdUuid')),
    targetHost: z.string().trim().min(1, t('validation.hostRequired')),
    targetPort: intInRange(1, 65535, t('validation.targetPortRange')),
    // Agent caps (crates/relvo-diag): MAX_COUNT=8, probe_timeout ≤15000ms.
    probeCount: intInRange(1, 8, t('validation.probeCountRange')),
    timeoutMs: intInRange(1, 15_000, t('validation.timeoutRange')),
    includeHops: z.boolean(),
  });
}

export interface SegmentFormValues {
  ruleId: string;
  targetHost: string;
  targetPort: string;
  probeCount: string;
  timeoutMs: string;
  includeHops: boolean;
}

export function reachabilityFormSchema(t: Translate) {
  return z.object({
    host: z.string().trim().min(1, t('validation.hostRequired')),
    port: intInRange(1, 65535, t('validation.targetPortRange')),
    timeoutMs: intInRange(1, 15_000, t('validation.timeoutRange')),
  });
}

export interface ReachabilityFormValues {
  host: string;
  port: string;
  timeoutMs: string;
}

export function canRunThroughput(capabilities: readonly string[]): boolean {
  return hasRequiredCapability('speedtest.run', capabilities);
}

export function isUuid(value: string): boolean {
  return UUID_RE.test(value.trim());
}
