import { QueryClient } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import { ME_QUERY_KEY, type SessionContextValue } from '../../auth/useSession';
import { prepareSetup, readSetup, retireSetup, setupOperator } from './receipt';

vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));

const target = '2582bb36-4e71-41d3-9f64-e846d28eabdc';
const owner = {
  user_id: 'ad63c7c9-622f-4f10-bad7-7ba5ec7a8371', tenant_id: '931a7c16-0b07-48ba-9166-2393a8421b28',
  role: 'super_admin', scopes: ['system.admin'], auth_method: 'cookie-session',
};
const session: SessionContextValue = {
  status: 'authenticated', me: owner, capabilities: ['routes.create'], error: null,
  login: vi.fn(), logout: vi.fn(), hasHadSession: true, sessionExpired: false,
};

function setup() {
  const client = new QueryClient();
  client.setQueryData(ME_QUERY_KEY, owner);
  const operator = setupOperator(session);
  if (!operator) throw new Error('missing operator');
  return { client, operator };
}

describe('new account setup', () => {
  it('keeps account data out of history, binds one request to its issuer and retires it', () => {
    const { client, operator } = setup();
    const first = prepareSetup(client, operator, target, 'rule');
    const next = prepareSetup(client, operator, target, 'grant');
    expect(Object.keys(next ?? {})).toEqual(['workspaceSetup']);
    expect(JSON.stringify(next)).not.toContain(target);
    expect(readSetup(client, operator, target)).toBeNull();
    expect(readSetup(client, operator, first?.workspaceSetup)).toBeNull();
    retireSetup(client, first?.workspaceSetup);
    expect(readSetup(new QueryClient(), operator, next?.workspaceSetup)).toBeNull();
    expect(readSetup(client, operator, next?.workspaceSetup)).toMatchObject({ workspaceId: target, task: 'grant' });
    retireSetup(client, next?.workspaceSetup);
    expect(readSetup(client, operator, next?.workspaceSetup)).toBeNull();
  });

  it.each(['admin', 'user'])('never treats system.admin as permission to act across workspaces for %s', role => {
    const { client, operator } = setup();
    const receipt = prepareSetup(client, operator, target, 'rule');
    const me = { ...owner, role };
    client.setQueryData(ME_QUERY_KEY, me);
    expect(setupOperator({ ...session, me })).toBeNull();
    expect(readSetup(client, operator, receipt?.workspaceSetup)).toBeNull();
    expect(prepareSetup(client, operator, target, 'grant')).toBeNull();
  });

  it('rejects expired requests, replaced actors and ambiguous workspace IDs', () => {
    const { client, operator } = setup();
    for (const id of [owner.tenant_id, '', ' ' + target, '00000000-0000-0000-0000-000000000000']) {
      expect(prepareSetup(client, operator, id, 'rule')).toBeNull();
    }
    const receipt = prepareSetup(client, operator, target, 'rule');
    if (!receipt) throw new Error('missing receipt');
    const now = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 60_001);
    try {
      expect(readSetup(client, operator, receipt.workspaceSetup)).toBeNull();
    } finally {
      now.mockRestore();
    }
    client.setQueryData(ME_QUERY_KEY, { ...owner, user_id: 'another' });
    expect(readSetup(client, operator, receipt.workspaceSetup)).toBeNull();
  });
});
