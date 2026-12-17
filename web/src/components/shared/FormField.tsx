import type { ReactNode } from 'react';

export interface FormFieldProps {
  /** Id of the control; the error text is exposed as `${id}-error`. */
  id: string;
  label: ReactNode;
  error?: string;
  hint?: string;
  children: ReactNode;
}

/**
 * Shared form field with a label, control and error message.
 * The caller renders the control with `id={id}` and, when `error` is
 * set, `aria-invalid` plus `aria-describedby={`${id}-error`}`.
 */
export function FormField({ id, label, error, hint, children }: FormFieldProps) {
  const errorId = `${id}-error`;
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="rv-label">
        {label}
      </label>
      {children}
      {hint && !error ? (
        <p id={`${id}-hint`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} role="alert" className="text-xs text-danger">
          {error}
        </p>
      ) : null}
    </div>
  );
}
