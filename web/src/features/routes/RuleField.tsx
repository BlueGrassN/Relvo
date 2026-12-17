import { cloneElement, type ReactElement } from 'react';
import { FormField as Field, type FormFieldProps } from '../../components/shared/FormField';

type Control = ReactElement<{ 'aria-describedby'?: string; 'aria-invalid'?: boolean }>;

export function FormField({ children, ...props }: Omit<FormFieldProps, 'children'> & { children: Control }) {
  const { id, error, hint } = props;
  const description = children.props['aria-describedby'] ?? (hint ? id + '-hint' : undefined);
  return (
    <Field {...props}>
      {cloneElement(children, {
        'aria-invalid': error ? true : undefined,
        'aria-describedby': error ? id + '-error' : description,
      })}
    </Field>
  );
}
