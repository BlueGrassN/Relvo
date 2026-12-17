import { isApiClientError } from '../../api/client';
import { errorMessageKey, type ErrorMessageKey } from '../auth/authApi';
import { registerAccount, type RegisterResponse } from './api';

/** Submit exactly the server's existing ordinary-account registration fields. */
export function submitRegistration(
  email: string,
  password: string,
  inviteCode: string,
): Promise<RegisterResponse> {
  const invite = inviteCode.trim();
  return registerAccount({
    email: email.trim(),
    password,
    ...(invite !== '' ? { invite_code: invite } : {}),
  });
}

export function registrationErrorMessageKey(error: unknown): ErrorMessageKey {
  if (isApiClientError(error)) {
    // Forbidden is intentionally shared by multiple policy decisions. There
    // is no public settings query or mode discriminator in the contract.
    if (error.code === 'FORBIDDEN') return { ns: 'auth', key: 'register.refused' };
    // Invalid invitations and duplicate emails must stay indistinguishable.
    if (error.code === 'BAD_REQUEST') return { ns: 'auth', key: 'register.notCompleted' };
  }
  return errorMessageKey(error);
}
