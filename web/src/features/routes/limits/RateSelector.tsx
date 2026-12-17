import { Bookmark } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../RuleField';
import { ProfileEditor } from './ProfileEditor';
import { profileKey, readProfiles, type RateProfile } from './profiles';
import { formatRate, mbpsText, parseMbps, STANDARD_RATES } from './rates';

export interface RateSelectorProps {
  /** Decimal bits per second. An invalid draft emits an empty string for route validation. */
  value: string;
  onChange: (bitsPerSecond: string) => void;
  userId?: string | null;
  workspaceId?: string | null;
  id?: string;
  error?: string | null;
}

export function RateSelector(props: RateSelectorProps) {
  // Remount local drafts and names immediately if the account or workspace changes.
  const storageKey = profileKey(props.userId, props.workspaceId);
  return <RateFields key={storageKey} {...props} storageKey={storageKey} />;
}

type Draft = { rate: string; choice: string; text?: string };

function RateFields({ value, onChange, error, id, storageKey }: RateSelectorProps & { storageKey: string | null }) {
  const { t } = useTranslation('limits');
  const generatedId = useId();
  const field = id ?? generatedId;
  const [profiles, setProfiles] = useState(() => readProfiles(storageKey));
  const [managing, setManaging] = useState(false);
  const [draft, setDraft] = useState<Draft | null>(null);

  // A saved rule has a numeric rate only. Never infer a named association
  // from matching numbers, or replace an in-progress decimal with a preset.
  const current = draft?.rate === value ? draft : null;
  const named = profiles?.find(p => 'profile:' + p.name === current?.choice && p.bitsPerSecond === value);
  const choice = current && (named || current.choice === 'custom') ? current.choice
    : value === '0' || STANDARD_RATES.includes(value) ? value : 'custom';
  const text = current?.text ?? mbpsText(value);
  const speedError = !parseMbps(text) && (text || value || error) ? t('invalidSpeed') : undefined;

  function apply(rate: string, choice: string, text?: string) {
    setDraft({ rate, choice, text });
    onChange(rate);
  }

  function select(option: string) {
    if (option === 'custom') return apply(parseMbps(text) ?? '', option, text);
    if (option === '0' || STANDARD_RATES.includes(option)) return apply(option, option);
    const profile = profiles?.find(p => 'profile:' + p.name === option);
    if (profile) apply(profile.bitsPerSecond, option);
  }

  function saved(next: RateProfile[], added?: RateProfile) {
    setProfiles(next);
    if (added) {
      apply(added.bitsPerSecond, 'profile:' + added.name);
      setManaging(false);
    }
  }

  return (
    <div className="min-w-0 space-y-2">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-[2_1_14rem]">
          <FormField id={field} label={t('label')}>
            <select id={field} className="rv-field" aria-describedby={field + '-hint'} value={choice}
              onChange={e => select(e.target.value)}>
              <option value="0">{t('default')}</option>
              <option value="custom">{t('custom')}</option>
              {!!profiles?.length && (
                <optgroup label={t('saved')}>
                  {profiles.map(p => (
                    <option key={p.name} value={'profile:' + p.name}>
                      {p.name} · {formatRate(p.bitsPerSecond, t('unlimited'))}
                    </option>
                  ))}
                </optgroup>
              )}
              <optgroup label={t('standard')}>
                {STANDARD_RATES.map(rate => (
                  <option key={rate} value={rate}>{formatRate(rate, t('unlimited'))}</option>
                ))}
              </optgroup>
            </select>
          </FormField>
        </div>
        {choice === 'custom' && (
          <div className="min-w-0 flex-[1_1_9rem]">
            <FormField id={field + '-rate'} label={t('mbps')} error={speedError}>
              <input id={field + '-rate'} className="rv-field tabular-nums" inputMode="decimal" placeholder="12.5"
                value={text} onChange={e => apply(parseMbps(e.target.value) ?? '', 'custom', e.target.value)} />
            </FormField>
          </div>
        )}
        {storageKey && profiles && (
          <button type="button" className="rv-btn sm:mt-7" aria-expanded={managing}
            aria-controls={managing ? field + '-profiles' : undefined} onClick={() => setManaging(!managing)}>
            <Bookmark aria-hidden />{t('manage')}
          </button>
        )}
      </div>
      <p id={field + '-hint'} className="text-xs text-muted-foreground">{t('hint')}</p>
      {storageKey && !profiles && <p className="text-xs text-muted-foreground" role="status">{t('readError')}</p>}
      {managing && storageKey && profiles && (
        <ProfileEditor id={field + '-profiles'} storageKey={storageKey} value={value} profiles={profiles} onSaved={saved} />
      )}
    </div>
  );
}
