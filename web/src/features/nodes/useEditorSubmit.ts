import { useRef, useState, type FormEvent } from 'react';
import type { FieldValues, UseFormHandleSubmit } from 'react-hook-form';

/**
 * Node and group editors unmount after a successful save. Claim the submit
 * before the asynchronous schema check, and keep it through the exit motion.
 * A declined confirmation returns undefined without starting a mutation.
 */
export function useEditorSubmit<T extends FieldValues>(
  validate: UseFormHandleSubmit<T>,
  save: (values: T) => Promise<unknown> | undefined,
  reveal: () => void,
) {
  const claimed = useRef(false);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const dialog = event.currentTarget.closest('dialog');
    if (claimed.current || !dialog?.open || dialog.inert) return;
    claimed.current = true;
    let saved = false;
    try {
      await validate(async (values) => {
        if (!dialog.open || dialog.inert) return;
        const request = save(values);
        if (!request) return;
        setBusy(true);
        // The mutation's error handler owns field errors and focus.
        saved = await request.then(() => true, () => false);
      }, reveal)(event);
    } finally {
      if (!saved) {
        claimed.current = false;
        setBusy(false);
      }
    }
  };

  return { submit, busy };
}
