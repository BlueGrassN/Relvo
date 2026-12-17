import { Check, Ellipsis, Plus, Search, Server, type LucideIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { useId, type ReactNode } from 'react';

export function NetworkTools({ groups, value, onChange, onCreate, children }: {
  groups?: boolean;
  value: string;
  onChange: (next: string) => void;
  onCreate: () => void;
  children?: ReactNode;
}) {
  const { t } = useTranslation('nodes');
  return (
    <header className="rv-card-head net-tools">
      <label className="rv-input-icon">
        <Search aria-hidden />
        <input type="search" className="rv-field" value={value} onChange={(event) => onChange(event.target.value)}
          aria-label={t('filters.searchLabel')} placeholder={t(groups ? 'filters.groupPlaceholder' : 'filters.searchPlaceholder')} />
      </label>
      {children}
      <button className="rv-btn rv-primary ml-auto" type="button" onClick={onCreate}>
        <Plus aria-hidden />{t(groups ? 'actions.createGroup' : 'actions.create')}
      </button>
    </header>
  );
}

export function NetworkEmpty({ filtered, groups, reset, create }: {
  filtered: boolean;
  groups?: boolean;
  reset: () => void;
  create: () => void;
}) {
  const { t } = useTranslation('nodes');
  return (
    <>
      <span className="net-symbol net-empty">{filtered ? <Search aria-hidden /> : <Server aria-hidden />}</span>
      <strong className="text-base text-foreground">{t(filtered ? 'empty.matches' : groups ? 'empty.groups' : 'empty.nodes')}</strong>
      <p>{t(filtered ? 'empty.filterHint' : groups ? 'empty.groupHint' : 'empty.nodeHint')}</p>
      <button className={filtered ? "rv-btn mt-2" : "rv-btn rv-primary mt-2"} onClick={filtered ? reset : create} type="button">
        {t(filtered ? 'filters.reset' : groups ? 'actions.createGroup' : 'actions.create')}
      </button>
    </>
  );
}

export function NodeTool({ label, icon: Icon, action, danger, disabled }: {
  label: string;
  icon: LucideIcon;
  action: () => void;
  danger?: boolean;
  disabled?: boolean;
}) {
  return (
    <button type="button" className={`rv-icon-btn ${danger ? 'net-delete' : ''}`} onClick={action}
      disabled={disabled} title={label} aria-label={label}>
      <Icon aria-hidden /><span>{label}</span>
    </button>
  );
}

/** Native popovers escape the table scroll container and handle light dismissal and Escape. */
export function NetworkActions({ name, children }: { name: string; children: ReactNode }) {
  const { t } = useTranslation('nodes');
  const id = useId();
  return <>
    <button type="button" className="rv-icon-btn" aria-label={t('actions.more', { name })}
      title={t('actions.more', { name })} popoverTarget={id}>
      <Ellipsis aria-hidden />
    </button>
    <div className="net-menu" id={id} popover="auto" role="group" aria-label={name}
      onClick={event => {
        if ((event.target as Element).closest('button, a')) event.currentTarget.hidePopover();
      }}>
      {children}
    </div>
  </>;
}

export function SetupSteps({ step }: { step: 1 | 2 | 3 }) {
  const { t } = useTranslation('nodes');
  return <ol className="net-steps">
    {(['setup.server', 'setup.agent', 'setup.ready'] as const).map((key, index) =>
      <li key={key} data-complete={index + 1 < step} aria-current={step === index + 1 ? 'step' : undefined}>
        <span>{index + 1 < step ? <Check size={14} aria-hidden /> : index + 1}</span>{t(key)}
      </li>)}
  </ol>;
}

export function NetworkSwitch<T extends string>({ label, options, current, onChange }: {
  label: string;
  options: readonly { value: T; label: string; icon: LucideIcon }[];
  current: T;
  onChange: (next: T) => void;
}) {
  return (
    <div className="net-switch" role="group" aria-label={label}>
      {options.map(({ value, label, icon: Icon }) => (
        <button key={value} type="button" aria-pressed={current === value} onClick={() => onChange(value)}>
          <Icon size={16} aria-hidden />{label}
        </button>
      ))}
    </div>
  );
}
