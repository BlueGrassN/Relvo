import { useLayoutEffect, useMemo, useState } from 'react';
import type { SessionContextValue } from '../auth/useSession';

type CopyFeedbackKey = 'actions.copied' | 'actions.copyFailed' | 'actions.noAddressesToCopy';
interface CopyFeedback {
  scope: object;
  key: CopyFeedbackKey;
}

export async function copyText(text: string, isCurrent?: () => boolean): Promise<void> {
  if (!text) throw new Error('nothing to copy');
  if (isCurrent && !isCurrent()) return;
  try {
    const clipboard = globalThis.navigator?.clipboard;
    if (typeof clipboard?.writeText === 'function') {
      await clipboard.writeText(text);
      return;
    }
  } catch {
    // Try the textarea fallback if this click still owns the copy.
  }
  // Already-submitted modern writes cannot be canceled, but don't start
  // another write after a newer click or a scope change.
  if (isCurrent && !isCurrent()) return;
  if (typeof document === 'undefined') throw new Error('clipboard unavailable');
  const area = document.createElement('textarea');
  area.value = text;
  try {
    document.body.appendChild(area);
    area.select();
    if (!document.execCommand('copy')) throw new Error('clipboard copy failed');
  } finally {
    area.remove();
  }
}

export function createCopyFeedback(publish: (feedback: CopyFeedback | null) => void) {
  type Owner = { scope: object; request: symbol | null };
  let active: Owner | null = null;
  return {
    activate(scope: object) {
      const owner: Owner = { scope, request: null };
      active = owner;
      return () => {
        if (active === owner) active = null;
      };
    },
    async copy(scope: object, text: string | null | undefined): Promise<void> {
      const owner = active;
      if (!owner || owner.scope !== scope) return;
      const request = Symbol();
      owner.request = request;
      if (!text) {
        publish({ scope, key: 'actions.noAddressesToCopy' });
        return;
      }
      publish(null);
      const isCurrent = () => active === owner && owner.request === request;
      let key: CopyFeedbackKey = 'actions.copied';
      try {
        await copyText(text, isCurrent);
      } catch {
        key = 'actions.copyFailed';
      }
      if (isCurrent()) publish({ scope, key });
    },
  };
}

export function useCopyFeedback({ status, me }: Pick<SessionContextValue, 'status' | 'me'>, workspaceId?: string) {
  const scopeKey = JSON.stringify([status, me?.user_id, me?.tenant_id, me?.role, me?.auth_method, me?.scopes, workspaceId]);
  // Give even a return to the same account and workspace a fresh identity.
  const scope = useMemo(() => ({ scopeKey }), [scopeKey]);
  const [feedback, setFeedback] = useState<CopyFeedback | null>(null);
  const [controller] = useState(() => createCopyFeedback(setFeedback));
  // Retire the old owner during commit, before a delayed rejection can fall back.
  useLayoutEffect(() => controller.activate(scope), [controller, scope]);
  return {
    copyAddress: (text: string | null | undefined) => { void controller.copy(scope, text); },
    copyMessage: feedback?.scope === scope ? feedback.key : null,
  };
}
