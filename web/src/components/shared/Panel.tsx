import { X, type LucideIcon } from 'lucide-react';
import { useId, useLayoutEffect, useRef, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import '../../styles/panels.css';
import '../../styles/motion.css';

/**
 * Only explicit dismissal waits for motion. If the owner revokes access or
 * unmounts, React removes the native dialog and its contents immediately.
 */
export function usePanel(onClose: () => void) {
  const ref = useRef<HTMLDialogElement>(null);
  const finish = (complete: () => void) => {
    const dialog = ref.current;
    if (!dialog?.open) return complete();
    if (dialog.hasAttribute('data-closing')) return;
    dialog.setAttribute('data-closing', '');
    dialog.inert = true;

    // The panel and backdrop finish together, including opacity-only exits.
    // Ignore decorative motion, inner dialogs and indefinite progress loops.
    const motion = dialog.getAnimations?.().find((animation) =>
      'transitionProperty' in animation && animation.transitionProperty === 'opacity');
    if (!motion) return complete();

    let finished = false;
    const done = () => {
      if (finished) return;
      finished = true;
      window.clearTimeout(timer);
      complete();
    };
    // A paused document or an interrupted transition must not strand a save.
    const timer = window.setTimeout(done, 400);
    void motion.finished.then(done, done);
  };
  return { ref, close: () => finish(onClose), finish };
}

export type PanelController = ReturnType<typeof usePanel>;

interface PanelProps {
  panel: PanelController;
  icon: LucideIcon;
  title: string;
  subtitle?: string;
  busy?: boolean;
  role?: 'dialog' | 'alertdialog';
  wide?: boolean;
  /** Keep a closed form mounted when the draft must survive dismissal. */
  open?: boolean;
  className?: string;
  children: ReactNode;
}

function outside(dialog: HTMLDialogElement, x: number, y: number) {
  const rect = dialog.getBoundingClientRect();
  return x < rect.left || x > rect.right || y < rect.top || y > rect.bottom;
}

/** Keep focus and scroll containment in the native top layer through exit. */
export function Panel({
  panel, icon: Icon, title, subtitle, busy, wide, role = 'dialog', open = true, className = '', children,
}: PanelProps) {
  const { t } = useTranslation('common');
  const id = useId();
  const { ref, close } = panel;
  const maskPress = useRef(false);
  useLayoutEffect(() => {
    const dialog = ref.current;
    if (!dialog || !open) return;
    maskPress.current = false;
    dialog.removeAttribute('data-closing');
    dialog.inert = false;
    dialog.showModal();
    dialog.querySelector<HTMLElement>('[data-initial-focus]')?.focus({ preventScroll: true });
    return () => dialog.close();
  }, [open, ref]);

  return (
    <dialog ref={ref} role={role} className={`rv-panel rv-dialog ${className}`} data-wide={wide || undefined}
      closedby={busy ? 'none' : 'closerequest'} aria-modal="true" aria-labelledby={id} aria-busy={busy}
      onKeyDown={(event) => {
        // A native cancel can be non-cancelable after a programmatic open.
        // Leave the first Escape to inner dialogs, pickers and IME composition.
        if (event.key !== 'Escape' || event.defaultPrevented || event.nativeEvent.isComposing
          || !(event.target instanceof Element) || event.target.closest('dialog') !== event.currentTarget
          || event.currentTarget.querySelector(':is(select:open, :popover-open)')) return;
        event.preventDefault();
        if (!busy) close();
      }}
      onCancel={(event) => {
        if (event.target !== event.currentTarget) return;
        event.preventDefault();
        event.stopPropagation();
        if (!busy) close();
      }}
      onPointerDown={(event) => {
        maskPress.current = !busy && event.target === event.currentTarget
          && outside(event.currentTarget, event.clientX, event.clientY);
      }}
      onClick={(event) => {
        const startedOutside = maskPress.current;
        maskPress.current = false;
        if (!busy && startedOutside && event.target === event.currentTarget
          && outside(event.currentTarget, event.clientX, event.clientY)) close();
      }}>
      <header className="rv-panel-head">
        <span className="rv-panel-icon"><Icon size={20} aria-hidden /></span>
        <div className="min-w-0 flex-1">
          <h2 id={id}>{title}</h2>
          {subtitle && <p className="text-xs text-muted-foreground"><bdi>{subtitle}</bdi></p>}
        </div>
        <button type="button" className="rv-icon-btn" title={t('actions.close')} aria-label={t('actions.close')} disabled={busy} onClick={close}>
          <X aria-hidden />
        </button>
      </header>
      {children}
    </dialog>
  );
}
