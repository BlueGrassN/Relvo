import { Children, isValidElement, type ReactElement, type ReactNode } from 'react';
import type { RelvoWizardSlotProps } from '../../../app/plugins';
import type { PathSelection } from '../paths';
import type { RouteFormState } from '../routeForm';

type Control = ReactElement<{
  children?: ReactNode;
  id?: string;
  disabled?: boolean;
  onClick?: () => void;
  onChange?: (event: { target: { value: string } }) => void;
  onSelect?: (path: PathSelection | null, patch: Partial<RouteFormState>) => void;
  onPatchDraft?: RelvoWizardSlotProps['onPatchDraft'];
}>;
export type Action = (controls: Control[]) => void;

export function controls(tree: ReactNode): Control[] {
  return Children.toArray(tree).flatMap((node): Control[] => {
    if (!isValidElement<Control['props']>(node)) return [];
    return [node, ...controls(node.props.children)];
  });
}

export function click(label: string): Action {
  return (nodes) => {
    const button = nodes.find((n) => n.type === 'button' && n.props.children === label);
    if (!button?.props.onClick || button.props.disabled) throw new Error(`No enabled button: ${label}`);
    button.props.onClick();
  };
}

export function change(id: string, value: string): Action {
  return (nodes) => {
    const field = nodes.find((n) => n.props.id === id && n.props.onChange);
    if (!field?.props.onChange || field.props.disabled) throw new Error(`No editable field: ${id}`);
    field.props.onChange({ target: { value } });
  };
}

export function patchDraft(patch: Partial<RouteFormState>): Action {
  return (nodes) => {
    const apply = nodes.find((n) => n.props.onPatchDraft)?.props.onPatchDraft;
    if (!apply) throw new Error('Missing wizard slot');
    apply(patch);
  };
}
