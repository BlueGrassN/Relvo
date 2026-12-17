import { useTranslation } from 'react-i18next';
import { Check, X } from 'lucide-react';
import { ShellDialog } from '../../app/ShellDialog';
import { DEFAULT_SKIN, SKINS, type Skin } from '../../app/skins';
import type { ThemeMode } from '../../app/theme';
import './skinDialog.css';

export function previewImage(id: number, mode: ThemeMode) {
  return new URL(`../../assets/theme-previews/${id}-${mode}.webp`, import.meta.url).href;
}

interface Props {
  theme: ThemeMode;
  skin: Skin;
  setSkin: (skin: Skin) => void;
  close: () => void;
}

export function SkinDialog({ theme, skin, setSkin, close }: Props) {
  const { t } = useTranslation('common');
  const title = t('theme.choose');
  return (
    <ShellDialog label={title} className="relvo-skins" onDismiss={close}>
      <div className="skin-picker">
        <header>
          <h2>{title}</h2>
          <button type="button" aria-label={t('actions.close')} onClick={close}><X size={20} /></button>
        </header>
        <div className="skin-options">
          {SKINS.map((option, index) => {
            const name = t('theme.skins.' + option);
            const selected = skin === option;
            return (
              <button key={option} type="button" aria-label={name} aria-pressed={selected}
                data-initial-focus={selected || undefined} onClick={() => { setSkin(option); close(); }}>
                <img alt="" src={previewImage(index + 1, theme)} width={1440} height={950} />
                <span>
                  {name}
                  {option === DEFAULT_SKIN && <small>{t('theme.default')}</small>}
                  {selected && <Check size={17} strokeWidth={2.5} />}
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </ShellDialog>
  );
}
