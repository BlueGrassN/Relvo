import { WalletCards } from 'lucide-react';

interface QuotaJumpProps {
  target: 'rule-quotas' | 'portal-balance';
  label: string;
  className: string;
}

// A fragment-only URL resolves against the panel's <base>, which can leave the current route.
export function QuotaJump({ target, label, className }: QuotaJumpProps) {
  const jump = () => {
    const section = document.getElementById(target);
    if (!section) return;
    section.focus({ preventScroll: true });
    section.scrollIntoView({ block: 'start' });
  };

  return (
    <button type="button" className={className} aria-controls={target} onClick={jump}>
      <WalletCards aria-hidden />{label}
    </button>
  );
}
