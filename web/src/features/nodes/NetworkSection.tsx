import { ChevronDown, type LucideIcon } from 'lucide-react';
import { useRef, type ReactNode } from 'react';

/** Keep registered fields mounted. A rejected submission must reveal its first invalid field. */
export function NetworkSection({ icon: Icon, title, children, invalid }: {
  icon: LucideIcon; title: string; children: ReactNode; invalid?: boolean;
}) {
  return (
    <details className="net-section" open={invalid || undefined}>
      <summary className="net-legend"><Icon size={17} aria-hidden />{title}<ChevronDown className="ml-auto" size={16} aria-hidden /></summary>
      <div className="space-y-4 pt-4">{children}</div>
    </details>
  );
}

export function showDetails(element: Element) {
  let fold = element.closest('details');
  while (fold) {
    fold.open = true;
    fold = fold.parentElement?.closest('details') ?? null;
  }
}

export function useFormIssue() {
  const formRef = useRef<HTMLFormElement>(null);
  const reveal = () => {
    requestAnimationFrame(() => {
      const form = formRef.current;
      if (!form) return;
      const issue = form.querySelector<HTMLElement>('[role="alert"]');
      if (!issue) return;
      showDetails(issue);
      const field = issue.id ? document.getElementById(issue.id.replace(/-error$/, '')) : null;
      const focus = field && !field.matches(':disabled') ? field : issue;
      if (focus === issue) issue.tabIndex = -1;
      focus.focus({ preventScroll: true });
      issue.scrollIntoView({ block: 'center' });
    });
  };
  return { formRef, reveal };
}
