import { Panel, type PanelController } from '../../components/shared/Panel';
import { Megaphone, Save, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../../components/shared/FormField';
import type {
  AnnouncementCreateRequest,
  AnnouncementResponse,
  AnnouncementSeverity,
  AnnouncementUpdateRequest,
} from './statusApi';

export interface AnnouncementEditorProps {
  panel: PanelController;
  /** Null = create mode; a row = edit mode. */
  initial: AnnouncementResponse | null;
  busy: boolean;
  error: string | null;
  onSave: (draft: AnnouncementCreateRequest & AnnouncementUpdateRequest) => void;
  onDelete?: (id: string) => void;
}

/** `datetime-local` value ↔ ISO instant (explicit UTC round-trip). */
function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}
function fromLocalInput(value: string): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

/**
 * Admin announcement editor (create/edit/delete). Rendered only for
 * `super_admin` sessions (fail-closed in the page; the server
 * re-enforces Admin/System authorization). Update semantics mirror
 * `dto/ops.rs`: absent = unchanged, explicit `null` expires_at clears.
 */
export function AnnouncementEditor({
  initial,
  busy,
  error,
  panel,
  onSave,
  onDelete,
}: AnnouncementEditorProps) {
  const { t } = useTranslation('status');
  const { t: tCommon } = useTranslation('common');
  const editing = initial !== null;
  const [title, setTitle] = useState(initial?.title ?? '');
  const [body, setBody] = useState(initial?.body ?? '');
  const [severity, setSeverity] = useState<AnnouncementSeverity>(initial?.severity ?? 'info');
  const [pinned, setPinned] = useState(initial?.pinned ?? false);
  const [publishAt, setPublishAt] = useState(toLocalInput(initial?.publish_at));
  const [expiresAt, setExpiresAt] = useState(toLocalInput(initial?.expires_at));
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const submit = () => {
    if (!title.trim()) {
      setFormError(t('validation.titleRequired'));
      return;
    }
    if (!body.trim()) {
      setFormError(t('validation.bodyRequired'));
      return;
    }
    // Keep seconds and timezone intact when editing only title or body.
    const publishIso = editing && publishAt === toLocalInput(initial.publish_at)
      ? initial.publish_at : fromLocalInput(publishAt);
    const expiresIso = editing && expiresAt === toLocalInput(initial.expires_at)
      ? initial.expires_at : fromLocalInput(expiresAt);
    const start = publishIso || initial?.publish_at;
    if (expiresIso && Date.parse(expiresIso) <= (start ? Date.parse(start) : Date.now())) {
      setFormError(t('validation.windowInvalid'));
      return;
    }
    setFormError(null);
    onSave({
      title: title.trim(),
      body: body.trim(),
      severity,
      pinned,
      ...(publishIso ? { publish_at: publishIso } : {}),
      // Create: omit = never expires. Edit: explicit null clears.
      ...(editing
        ? { expires_at: expiresIso ?? null }
        : expiresIso
          ? { expires_at: expiresIso }
          : {}),
    });
  };

  return (
    <Panel panel={panel} icon={Megaphone} busy={busy}
      title={editing ? t('announcementForm.edit') : t('announcementForm.new')}>
      <form className="rv-panel-form" onSubmit={(event) => {
        event.preventDefault();
        if (!busy && !confirmDelete) submit();
      }}>
        <div className="rv-panel-body">
          <fieldset className="min-w-0 space-y-4" disabled={busy}>
            <p className="text-sm text-muted-foreground">{t(!editing ? 'announcementForm.globalHint'
              : initial.workspace_id == null ? 'announcementManagement.globalScope' : 'announcementManagement.workspaceScope')}</p>
            <FormField id="ann-title" label={t('announcementForm.titleField')}>
              <input
                id="ann-title" data-initial-focus
                className="rv-field"
                value={title}
                maxLength={200}
                onChange={(e) => setTitle(e.target.value)}
              />
            </FormField>
            <FormField id="ann-body" label={t('announcementForm.bodyField')}>
              <textarea
                id="ann-body"
                className="rv-field"
                rows={5}
                value={body}
                maxLength={10_000}
                onChange={(e) => setBody(e.target.value)}
              />
            </FormField>
            <div className="grid gap-3 sm:grid-cols-2">
              <FormField id="ann-severity" label={t('announcementForm.severityField')}>
                <select
                  id="ann-severity"
                  className="rv-field"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as AnnouncementSeverity)}
                >
                  {(['info', 'warning', 'critical'] as const).map((s) => (
                    <option key={s} value={s}>
                      {t(`severity.${s}`)}
                    </option>
                  ))}
                </select>
              </FormField>
              <label className="flex items-end gap-2 pb-2 text-sm">
                <input
                  type="checkbox"
                  checked={pinned}
                  onChange={(e) => setPinned(e.target.checked)}
                  className="size-4"
                />
                {t('announcementForm.pinnedField')}
              </label>
            </div>
            <details open={editing || !!publishAt || !!expiresAt || undefined}>
              <summary className="mb-3 cursor-pointer text-sm font-medium text-primary">
                {t('announcementForm.timing')}
              </summary>
              <div className="grid gap-3 sm:grid-cols-2">
                <FormField id="ann-publish" label={t(editing ? 'announcementForm.publishAtEdit' : 'announcementForm.publishAtField')}>
                  <input
                    id="ann-publish"
                    type="datetime-local"
                    className="rv-field"
                    value={publishAt}
                    onChange={(e) => setPublishAt(e.target.value)}
                  />
                </FormField>
                <FormField id="ann-expires" label={t('announcementForm.expiresAtField')}>
                  <input
                    id="ann-expires"
                    type="datetime-local"
                    className="rv-field"
                    value={expiresAt}
                    min={publishAt || undefined}
                    onChange={(e) => setExpiresAt(e.target.value)}
                  />
                </FormField>
              </div>
            </details>
            {formError || error ? (
              <p role="alert" className="rounded-xl border border-danger/30 bg-danger/5 p-3 text-sm text-danger">
                {formError ?? error}
              </p>
            ) : null}
          </fieldset>
        </div>
        <footer className="rv-panel-foot">
          {editing && onDelete && (
            confirmDelete ? (
              <>
                <p className="w-full text-danger" role="alert">{t('announcementForm.deleteConfirm')}</p>
                <button type="button" className="rv-btn rv-danger" disabled={busy}
                  onClick={() => onDelete(initial.id)}>
                  <Trash2 aria-hidden />{t('announcementForm.delete')}
                </button>
                <button type="button" className="rv-btn" disabled={busy} onClick={() => setConfirmDelete(false)}>
                  {tCommon('actions.cancel')}
                </button>
              </>
            ) : (
              <button type="button" className="rv-btn rv-danger mr-auto" disabled={busy} onClick={() => setConfirmDelete(true)}>
                <Trash2 aria-hidden />{t('announcementForm.delete')}
              </button>
            )
          )}
          {!confirmDelete && (
            <>
              <button type="button" disabled={busy} className="rv-btn" onClick={panel.close}>{tCommon('actions.cancel')}</button>
              <button type="submit" disabled={busy} className="rv-btn rv-primary">
                <Save aria-hidden />{t('announcementForm.save')}
              </button>
            </>
          )}
        </footer>
      </form>
    </Panel>
  );
}
