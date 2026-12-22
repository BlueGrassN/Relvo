import { describe, expect, it, vi } from 'vitest';

/**
 * Slot-patch wiring test: `RouteWizard` binds plugin
 * `routeWizardSlots` to its real form via `applySlotPatch`, so a
 * slot patch must reach `buildCreatePayload`. The wizard module
 * tree imports `@/components/shared/FormField` and (transitively,
 * via `api/client`) `@/lib/boot`; node-env vitest has no `@`
 * alias, so both are virtual-stubbed (same pattern as
 * `features/status/statusApi.test.ts`). `@/app/plugins` is a
 * type-only import in the wizard and is erased at runtime.
 */
const bootStub = vi.hoisted(() => ({
  getBootConfig: () => ({
    secretBasePath: '',
    apiBasePath: '/api/v1',
    siteTitle: 'Relvo Console',
    defaultLocale: 'zh' as const,
  }),
  normalizeApiBasePath: (value: string) => value,
  resolveBaseHref: (subPath = '') => subPath || '/',
}));
// @ts-expect-error -- vitest 5 types omit the runtime-supported `{ virtual: true }` option.
vi.mock('@/lib/boot', () => bootStub, { virtual: true });
// @ts-expect-error -- vitest 5 types omit the runtime-supported `{ virtual: true }` option.
vi.mock('@/components/shared/FormField', () => ({ FormField: () => null }), { virtual: true });

import { applySlotPatch } from './RouteWizard';
import { buildCreatePayload, emptyRouteForm, type RouteFormState } from './routeForm';

const WS = '11111111-1111-4111-8111-111111111111';

function validForm(): RouteFormState {
  const f = emptyRouteForm(WS);
  f.matcher_value = '8443';
  f.targets = [{ host: '127.0.0.1', port: '8080', weight: '1', dns_policy: 'prefer_v4', allow_private_lan: false }];
  return f;
}

describe('applySlotPatch (wizard slot → real form)', () => {
  it('slot patch reaches buildCreatePayload with type coercion', () => {
    const { form, extra } = applySlotPatch(validForm(), {
      remark: 'slot-note',
      sort_order: 7,
      guard_require_tls: true,
      extension_only_field: 'kept-in-draft-only',
    });
    const payload = buildCreatePayload(form);
    expect(payload.remark).toBe('slot-note');
    expect(payload.sort_order).toBe(7);
    expect(payload.guard.require_tls).toBe(true);
    expect(extra).toEqual({ extension_only_field: 'kept-in-draft-only' });
    expect(payload).not.toHaveProperty('extension_only_field');
  });

  it('unknown-only patch leaves the form unchanged and reports extras', () => {
    const base = validForm();
    const { form, extra } = applySlotPatch(base, { something_custom: 42 });
    expect(form).toEqual(base);
    expect(extra).toEqual({ something_custom: 42 });
  });

  it('null clears a string field (slot-visible draft semantics)', () => {
    const base = validForm();
    base.remark = 'before';
    const { form, extra } = applySlotPatch(base, { remark: null });
    expect(form.remark).toBe('');
    expect(extra).toEqual({});
    expect(buildCreatePayload(form).remark).toBe('');
  });

  it('array patch replaces hops wholesale', () => {
    const hops = [{ node_id: '22222222-2222-4222-8222-222222222222', scheme: 'tls' as const, endpoint: 'hop.example.com:443', via_endpoint: '', server_name: '', pinned_spki_sha256: '', origin: 'local' as const }];
    const { form } = applySlotPatch(validForm(), { hops });
    expect(form.hops).toEqual(hops);
    expect(buildCreatePayload(form).hops).toHaveLength(1);
  });
});
