import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError } from '../../api/client';
import { changePassword, passwordError, passwordIssue } from './changePassword';

const api = vi.hoisted(() => ({ GET: vi.fn(), POST: vi.fn() }));
vi.mock('@/lib/boot', () => ({ getBootConfig: () => ({ secretBasePath: '' }) }));
vi.mock('../../api/client', async load => ({ ...await load<typeof import('../../api/client')>(), apiClient: api }));

describe('self-service password change', () => {
  const current = 'test-only current';
  const next = ' test-only new  ';
  beforeEach(() => {
    vi.resetAllMocks();
    api.GET.mockResolvedValue({ data: { data: { user_id: 'me' } }, response: new Response() });
  });

  it('counts Unicode characters and UTF-8 bytes without trimming', () => {
    for (const length of [11, 12, 256, 257]) {
      const value = '🌿'.repeat(length);
      expect(passwordIssue(current, value, value)).toBe(length === 11 || length === 257 ? 'newInvalid' : null);
    }
    expect(passwordIssue('密'.repeat(342), next, next)).toBe('currentInvalid');
    expect(passwordIssue('', next, next)).toBe('currentInvalid');
    expect(passwordIssue(current, current, current)).toBe('newInvalid');
    expect(passwordIssue(current, next, next.trim())).toBe('mismatch');
    expect(passwordIssue(current, next, next)).toBeNull();
  });

  it('checks the account first and sends only the two contracted fields', async () => {
    expect(await changePassword('other', current, next)).toBe('switch');
    expect(api.POST).not.toHaveBeenCalled();
    api.POST.mockResolvedValue({ response: new Response(), data: { data: { changed: true } } });
    expect(await changePassword('me', current, next)).toBe('changed');
    expect(api.POST).toHaveBeenCalledWith('/api/v1/auth/change-password',
      { body: { current_password: current, new_password: next } });
  });

  it('requires HTTP 200 and a positive confirmation in an envelope', async () => {
    api.POST.mockResolvedValueOnce({ response: new Response(null, { status: 201 }), data: { data: { changed: true } } })
      .mockResolvedValueOnce({ response: new Response(), data: { data: { changed: false } } })
      .mockResolvedValueOnce({ response: new Response(), data: { changed: true } });
    expect(await changePassword('me', current, next)).toBe('unknown');
    expect(await changePassword('me', current, next)).toBe('unknown');
    await expect(changePassword('me', current, next)).rejects.toBeInstanceOf(ApiClientError);
  });

  it('localizes validation and request failures without echoing response messages', () => {
    for (const [status, code, reason_code, expected] of [
      [400, 'VALIDATION_FAILED', 'current_password_invalid', 'change.currentInvalid'],
      [400, 'VALIDATION_FAILED', 'new_password_invalid', 'change.newInvalid'],
      [403, 'FORBIDDEN', '', 'change.refresh'],
      [429, 'RATE_LIMITED', '', 'errors.rateLimited'],
      [0, 'NETWORK_ERROR', '', 'change.unknown'],
    ] as const) {
      const error = new ApiClientError({ status, code, params: { reason_code }, message: 'private diagnostic' });
      expect(passwordError(error).key).toBe(expected);
    }
  });
});
