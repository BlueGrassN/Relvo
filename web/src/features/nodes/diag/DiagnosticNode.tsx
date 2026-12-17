import { useEffect, useId, useRef } from 'react';
import { useLocation } from 'react-router';
import { useTranslation } from 'react-i18next';
import { FormField } from '../../../components/shared/FormField';
import { nodeErrorKey } from '../api';
import { useGroupMemberPicker, type NodeChoice } from '../useGroupMemberPicker';

interface Props {
  id: string;
  label: string;
  value: string;
  error?: string;
  disabled: boolean;
  onChoose: (node?: NodeChoice) => void;
}

export function ProbingNodeField({ id, value, onChange, disabled }: {
  id: string; value: string; onChange: (id: string) => void; disabled: boolean;
}) {
  const { t } = useTranslation('diag');
  return <DiagnosticNode id={id} label={t('fields.probingNode')} value={value} disabled={disabled}
    onChoose={node => onChange(node?.id ?? '')} />;
}

/** Use the same read ticket as the group picker. A new search immediately
 * clears the selection. A late response cannot reselect a previous page. */
export function DiagnosticNode({ id, value, label, error, disabled, onChoose }: Props) {
  const { t } = useTranslation('nodes');
  const { t: diag } = useTranslation('diag');
  const picker = useGroupMemberPicker(id, useId());
  const { state } = useLocation();
  const automatic = useRef(true);
  const available = picker.data?.items.filter(node => node.status === 'online');
  const single = !picker.canNext && available?.length === 1 ? available[0] : undefined;
  const suggestion = state?.probingNodeId ? available?.find(node => node.id === state.probingNodeId) : single;

  // Never infer an alternative after a deliberate search or page change.
  useEffect(() => {
    if (!disabled && !value && automatic.current && suggestion) onChoose(suggestion);
  }, [disabled, value, suggestion, onChoose]);

  const browse = (move: () => void) => {
    if (disabled) return;
    automatic.current = false;
    onChoose();
    move();
  };
  const more = picker.canNext || picker.page > 1 || picker.q || picker.draft || picker.error;
  return <div className="space-y-2 net-test-wide">
    <FormField id={id} label={label}
      error={picker.error ? t(nodeErrorKey(picker.error)) : error}
      hint={picker.data?.items.length === 0 ? t(picker.q ? 'groups.memberPicker.noMatches' : 'groups.memberPicker.empty')
        : available?.length === 0 ? diag('empty.noOnline') : undefined}>
      <select id={id} value={value} disabled={disabled || !picker.data}
        className="rv-field" aria-invalid={Boolean(error)} onChange={event => {
          const node = picker.currentPage()?.items.find(option => option.id === event.target.value);
          if (node?.status === 'online') {
            automatic.current = false;
            onChoose(node);
          }
        }}>
        <option value="" disabled>{diag('chooseNode')}</option>
        {picker.data?.items.map(node => (
          <option key={node.id} value={node.id} disabled={node.status !== 'online'}>{node.name} · {t('status.' + node.status)}</option>
        ))}
      </select>
    </FormField>
    {more && <div className="flex flex-wrap items-center gap-1 text-xs" role="group" aria-label={label}>
      <input id={id + '-q'} type="search" className="rv-field" disabled={disabled} value={picker.draft}
        aria-label={t('groups.memberPicker.searchLabel')} placeholder={t('filters.searchPlaceholder')}
        onChange={event => picker.setDraft(event.target.value)}
        onKeyDown={event => {
          if (event.key === 'Enter' && !event.nativeEvent.isComposing) {
            event.preventDefault();
            browse(picker.search);
          }
        }} />
      <button id={id + '-search'} type="button" className="rv-btn" disabled={disabled} onClick={() => browse(picker.search)}>
        {t('groups.memberPicker.search')}
      </button>
      <button type="button" className="rv-btn" disabled={disabled} onClick={() => browse(picker.clear)}>
        {t('groups.memberPicker.clear')}
      </button>
      <span className="basis-full text-muted-foreground" role="status">
        {t('groups.memberPicker.page', { page: picker.page })}
        {picker.q && ' · ' + t('groups.memberPicker.appliedName', { q: picker.q })}
      </span>
      <button type="button" className="rv-btn" disabled={disabled || picker.page === 1}
        onClick={() => browse(picker.previous)}>{t('common:table.previousPage')}</button>
      <button id={id + '-next'} type="button" className="rv-btn" disabled={disabled || !picker.canNext}
        onClick={() => browse(picker.next)}>{t('common:table.nextPage')}</button>
    </div>}
  </div>;
}
