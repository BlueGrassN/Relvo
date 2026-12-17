import { isApiClientError } from '../../api/client';
import { postWithStatus } from '../../api/request';
import { errorMessageKey, fetchMe, type ErrorMessageKey } from '../auth/authApi';
import { validNewPassword, withinPasswordLimit } from '../auth/passwordPolicy';

export function passwordIssue(current: string, next: string, confirmation: string) {
  if (!current || !withinPasswordLimit(current)) return 'currentInvalid';
  if (!validNewPassword(next) || current === next) return 'newInvalid';
  if (next !== confirmation) return 'mismatch';
  return null;
}

export function passwordError(error: unknown): ErrorMessageKey {
  if (isApiClientError(error)) {
    if (error.code === 'VALIDATION_FAILED') {
      if (error.params.reason_code === 'current_password_invalid') return { ns: 'auth', key: 'change.currentInvalid' };
      if (error.params.reason_code === 'new_password_invalid') return { ns: 'auth', key: 'change.newInvalid' };
    }
    if (error.status === 403) return { ns: 'auth', key: 'change.refresh' };
    if (!error.status || error.status >= 500) return { ns: 'auth', key: 'change.unknown' };
  }
  return errorMessageKey(error);
}

// Never put passwords into query or mutation caches. Check the live account
// before sending because another tab can switch the active browser session.
export async function changePassword(userId: string, current: string, next: string) {
  const live = await fetchMe();
  if (live.user_id !== userId) return 'switch';
  const result = await postWithStatus<{ changed: boolean }>('/api/v1/auth/change-password', {
    current_password: current, new_password: next,
  });
  return result.status === 200 && result.data?.changed === true ? 'changed' : 'unknown';
}
