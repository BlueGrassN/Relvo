import type { ComponentProps } from 'react';
import { cn } from '@/lib/utils';

// Adapted from the shadcn/ui New York v4 Kbd registry item for Relvo's inline shortcut hints.
export function Kbd({ className, ...props }: ComponentProps<'kbd'>) {
  return (
    <kbd
      data-slot="kbd"
      className={cn('items-center gap-1', className)}
      {...props}
    />
  );
}
