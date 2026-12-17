import { FileUp } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';

export interface ImportFilePickerProps {
  onFiles: (files: FileList | null) => void;
  onOpenPicker: () => void;
}

/**
 * Drag-drop + click/keyboard file picker for import. Pass the whole
 * selection so the page can reject multiple files before any read.
 */
export function ImportFilePicker({ onFiles, onOpenPicker }: ImportFilePickerProps) {
  const { t } = useTranslation('import');
  const [dragOver, setDragOver] = useState(false);
  return (
    <button
      type="button"
      aria-label={t('actions.dropHere')}
      className="imp-picker"
      data-active={dragOver}
      onDragOver={(e) => {
        e.preventDefault();
        setDragOver(true);
      }}
      onDragLeave={() => setDragOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragOver(false);
        onFiles(e.dataTransfer.files ?? null);
      }}
      onClick={onOpenPicker}
    >
      <FileUp size={27} aria-hidden />
      {t('actions.dropHere')}
    </button>
  );
}
