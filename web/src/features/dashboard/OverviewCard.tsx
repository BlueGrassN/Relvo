import type { LucideIcon } from 'lucide-react';

/** Keep the number and its unit visually distinct without splitting the accessible text. */
export function OverviewCard({
  title,
  value,
  sub,
  icon: Icon,
  tone,
}: {
  title: string;
  value: string;
  sub?: string;
  icon: LucideIcon;
  tone: 'teal' | 'amber' | 'violet' | 'cyan';
}) {
  const space = value.indexOf(' ');
  return (
    <div className="ov-stat" data-tone={tone}>
      <span className="ov-icon"><Icon size={18} aria-hidden /></span>
      <h2 className="ov-stat-title">{title}</h2>
      <div className="ov-value" key={value}>
        {space === -1 ? value : <>{value.slice(0, space)}<span>{value.slice(space)}</span></>}
      </div>
      {sub && <p className="text-xs text-muted-foreground">{sub}</p>}
    </div>
  );
}
