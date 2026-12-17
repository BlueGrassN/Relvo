import { useLayoutEffect, useRef } from 'react';

/** Open nested sections before focusing a field rejected during validation. */
export function useWizardFocus(errors: Record<string, string>, submitError: string | null) {
  const panel = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const body = panel.current;
    if (!body) return;
    body.scrollTop = 0;
    body.focus({ preventScroll: true });
  }, []);
  useLayoutEffect(() => {
    const body = panel.current;
    if (!body) return;
    const issue = body.querySelector<HTMLElement>('[aria-invalid="true"]')
      ?? body.querySelector<HTMLElement>('[role="alert"]');
    if (!issue) return;
    for (let fold = issue.closest('details'); fold; fold = fold.parentElement?.closest('details') ?? null) fold.open = true;
    issue.focus({ preventScroll: true });
    issue.scrollIntoView({ block: 'center' });
  }, [errors, submitError]);

  return panel;
}
