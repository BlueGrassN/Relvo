import { Eye, EyeOff, LockKeyhole } from 'lucide-react';
import { useState, type ComponentProps } from 'react';
import { useTranslation } from 'react-i18next';

export function PasswordInput({ visibilityKey = 0, ...props }: Omit<ComponentProps<'input'>, 'type'> & {
  /** Change to hide the password without replacing the native input. */
  visibilityKey?: number;
}) {
  const { t } = useTranslation('auth');
  const [revealed, setRevealed] = useState<number | null>(null);
  const visible = revealed === visibilityKey;
  const label = t(visible ? 'login.hidePassword' : 'login.showPassword');
  return (
    <div className="rv-input-icon">
      <LockKeyhole aria-hidden />
      <input {...props} type={visible ? 'text' : 'password'} className="rv-field pr-12" />
      <button
        type="button"
        className="rv-icon-btn"
        aria-label={label}
        title={label}
        onClick={() => setRevealed(visible ? null : visibilityKey)}
        disabled={props.disabled}
      >
        {visible ? <EyeOff aria-hidden /> : <Eye aria-hidden />}
      </button>
    </div>
  );
}
