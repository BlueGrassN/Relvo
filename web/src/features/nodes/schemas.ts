import type { RouteTransport } from '../../app/plugins';
import { z } from 'zod';
import { bareHost, listenerPort, type ConnectionMode } from './managed';
import {
  isEffectivePoolEmpty,
  parsePortSpec,
  portSpecErrorKey,
} from './portSpec';

export {
  DEFAULT_PORT_POOL,
  MAX_PORT,
  MAX_PORT as PORT_MAX,
  MIN_PORT,
  canonicalizeRanges,
  formatPortSpec,
  isEffectivePoolEmpty,
  parsePortSpec,
  portSpecErrorKey,
  splitLines,
  subtractRanges,
  type PortRange,
  type PortSpecErrorCode,
  type PortSpecResult,
} from './portSpec';

/**
 * Zod form schemas for nodes/groups/enroll (localized messages via
 * the injected `t`). Port grammar lives in `./portSpec` (mirrors
 * the landed backend parser); the server stays authoritative and
 * its `VALIDATION_FAILED` field errors map back in the editors.
 */

export function isValidTimezone(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed === '') return false;
  try {
    Intl.DateTimeFormat(undefined, { timeZone: trimmed });
    return true;
  } catch {
    return false;
  }
}

export const NODE_BILLING_DIRECTIONS = [
  'nic_tx_only',
  'nic_max_rx_tx',
  'nic_bidir_rx_plus_tx',
] as const;
export const OVER_LIMIT_ACTIONS = ['alert', 'no_new', 'drain', 'pause'] as const;
export const GROUP_ROLES = ['ingress', 'egress', 'relay', 'hybrid'] as const;
export const GROUP_BILLING_DIRECTIONS = ['both_sum', 'max_inout', 'egress_only'] as const;
export const GROUP_MULTIPLIER_MODES = ['ingress_only', 'sum', 'product'] as const;

export type NodeBillingDirection = (typeof NODE_BILLING_DIRECTIONS)[number];
export type OverLimitAction = (typeof OVER_LIMIT_ACTIONS)[number];

type Translate = (key: string) => string;

function digitsOrEmpty(message: string) {
  return z
    .string()
    .trim()
    .refine((v) => v === '' || /^\d+$/.test(v), message);
}

function portSpecField(t: Translate) {
  return z.string().refine((v) => {
    if (v.trim() === '') return true;
    const key = portSpecErrorKey(v);
    return key === undefined;
  }, t('validation.portInvalidRange'));
}

export interface NodeFormSchemaOptions {
  /** Empty listen and public lists are valid for both creation and updates. */
  mode: 'create' | 'edit';
  /** False when the stored tunnel endpoint is a preserved non-single-object shape. */
  tunnelEditable: boolean;
  hasTunnel?: boolean;
  transports?: readonly RouteTransport[];
}

export function nodeFormSchema(t: Translate, options: NodeFormSchemaOptions) {
  return z
    .object({
      name: z
        .string()
        .trim()
        .min(1, t('validation.nameRequired'))
        .max(128, t('validation.nameTooLong')),
      listenIps: z.string(),
      connectionMode: z.enum(['managed', 'manual', 'direct']).optional(),
      publicAddrs: z.string(),
      tunnelAddr: z.string().trim(),
      tunnelPort: z.string().trim(),
      listenerPorts: z.record(z.string(), z.string().trim()).optional(),
      natPortMap: z.string().trim().superRefine((v, ctx) => {
        if (!v) return;
        try {
          const parsed: unknown = JSON.parse(v);
          if (!parsed || typeof parsed !== 'object') {
            ctx.addIssue({ code: 'custom', message: t('validation.natShapeInvalid') });
          }
        } catch {
          ctx.addIssue({ code: 'custom', message: t('validation.natJsonInvalid') });
        }
      }),
      portPoolSpec: portSpecField(t),
      reservedPorts: portSpecField(t),
      ed25519Pubkey: z
        .string()
        .trim()
        .refine((v) => v.length <= 1024 && !/\s/.test(v), t('validation.pubkeyInvalid')),
      monthlyLimit: digitsOrEmpty(t('validation.limitInvalid')).refine(
        (v) => v === '' || Number(v) <= Number.MAX_SAFE_INTEGER,
        t('validation.limitTooLarge'),
      ),
      billingResetDay: z
        .string()
        .trim()
        .refine((v) => {
          if (!/^\d+$/.test(v)) return false;
          const n = Number(v);
          return n >= 1 && n <= 28;
        }, t('validation.resetDayInvalid')),
      billingTimezone: z
        .string()
        .trim()
        .refine(isValidTimezone, t('validation.timezoneInvalid')),
      nodeBillingDirection: z.enum(NODE_BILLING_DIRECTIONS),
      overLimitAction: z.enum(OVER_LIMIT_ACTIONS),
      provider: z.string().trim(),
      expiresAt: z
        .string()
        .trim()
        .refine((v) => v === '' || !Number.isNaN(Date.parse(v)), t('validation.expiresInvalid')),
      maxOfflineSecs: digitsOrEmpty(t('validation.maxOfflineInvalid')),
    })
    .superRefine((values, ctx) => {
      if (options.tunnelEditable && values.connectionMode === 'managed') {
        if (!bareHost(values.tunnelAddr)) {
          ctx.addIssue({ code: 'custom', path: ['tunnelAddr'], message: t('setup.addressError') });
        }
        if (values.natPortMap) {
          try {
            const mapping: unknown = JSON.parse(values.natPortMap);
            if (mapping && typeof mapping === 'object' && Object.keys(mapping).length) {
              ctx.addIssue({ code: 'custom', path: ['natPortMap'], message: t('setup.natError') });
            }
          } catch {
            // The field validator already reports malformed JSON.
          }
        }
      } else if (options.tunnelEditable && values.connectionMode !== 'direct'
        && (options.hasTunnel || values.connectionMode === 'manual' || values.tunnelAddr || values.tunnelPort)) {
        if (!values.tunnelAddr) {
          ctx.addIssue({ code: 'custom', path: ['tunnelAddr'], message: t('validation.tunnelAddrRequired') });
        } else if (!bareHost(values.tunnelAddr)) {
          ctx.addIssue({ code: 'custom', path: ['tunnelAddr'], message: t('setup.addressError') });
        }
        const port = Number(values.tunnelPort);
        const used = new Set(['TCP:' + port]);
        for (const [key, text] of Object.entries(values.listenerPorts ?? {})) {
          if (!text) continue;
          const transport = options.transports?.find(item => item.scheme === key);
          const socket = transport?.carrier + ':' + Number(text);
          if (!transport || !/^\d+$/.test(text) || !listenerPort(Number(text)) || used.has(socket)) {
            ctx.addIssue({ code: 'custom', path: ['listenerPorts', key], message: t('setup.invalidPort') });
          }
          used.add(socket);
        }
        if (!/^\d+$/.test(values.tunnelPort) || !listenerPort(port)) {
          ctx.addIssue({ code: 'custom', path: ['tunnelPort'], message: t('validation.tunnelPortInvalid') });
        }
      }
      if (values.portPoolSpec.trim() !== '' && !parsePortSpec(values.portPoolSpec).ok) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['portPoolSpec'],
          message: t(portSpecErrorKey(values.portPoolSpec) ?? 'validation.portInvalidRange'),
        });
      }
      if (values.reservedPorts.trim() !== '' && !parsePortSpec(values.reservedPorts).ok) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['reservedPorts'],
          message: t(portSpecErrorKey(values.reservedPorts) ?? 'validation.portInvalidRange'),
        });
      }
      if (
        parsePortSpec(values.portPoolSpec).ok &&
        parsePortSpec(values.reservedPorts).ok &&
        isEffectivePoolEmpty(values.portPoolSpec, values.reservedPorts)
      ) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['portPoolSpec'],
          message: t('validation.portEmptyEffective'),
        });
      }
    });
}

export interface NodeFormValues {
  connectionMode?: ConnectionMode;
  name: string;
  listenIps: string;
  publicAddrs: string;
  tunnelAddr: string;
  tunnelPort: string;
  listenerPorts?: Record<string, string>;
  natPortMap: string;
  portPoolSpec: string;
  reservedPorts: string;
  ed25519Pubkey: string;
  monthlyLimit: string;
  billingResetDay: string;
  billingTimezone: string;
  nodeBillingDirection: NodeBillingDirection;
  overLimitAction: OverLimitAction;
  provider: string;
  expiresAt: string;
  maxOfflineSecs: string;
}

export function groupFormSchema(t: Translate) {
  const bps = (message: string, min = 1) =>
    z
      .string()
      .trim()
      .refine((v) => {
        if (!/^\d+$/.test(v)) return false;
        const n = Number(v);
        return Number.isSafeInteger(n) && n >= min;
      }, message);
  return z.object({
    name: z
      .string()
      .trim()
      .min(1, t('validation.nameRequired'))
      .max(128, t('validation.nameTooLong')),
    role: z.enum(GROUP_ROLES),
    publicAddrs: z.string(),
    billingDirection: z.enum(GROUP_BILLING_DIRECTIONS),
    multiplierMode: z.enum(GROUP_MULTIPLIER_MODES),
    multiplierBps: bps(t('validation.bpsNonnegative'), 0),
    overheadBps: bps(t('validation.bpsPositive')),
    allowPrivateTargets: z.boolean(),
  });
}

export interface GroupFormValues {
  name: string;
  role: (typeof GROUP_ROLES)[number];
  publicAddrs: string;
  billingDirection: (typeof GROUP_BILLING_DIRECTIONS)[number];
  multiplierMode: (typeof GROUP_MULTIPLIER_MODES)[number];
  multiplierBps: string;
  overheadBps: string;
  allowPrivateTargets: boolean;
}

/** Enroll-token TTL: backend clamps to ≤900s and rejects 0. */
export function enrollFormSchema(t: Translate) {
  return z.object({
    ttlSecs: z
      .string()
      .trim()
      .refine((v) => {
        if (v === '') return true;
        if (!/^\d+$/.test(v)) return false;
        const n = Number(v);
        return n >= 1 && n <= 900;
      }, t('validation.ttlInvalid')),
  });
}

export interface EnrollFormValues {
  ttlSecs: string;
}

export const MAX_LIMIT_BYTES = Number.MAX_SAFE_INTEGER;
