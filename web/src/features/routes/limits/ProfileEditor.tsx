import { Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FormField } from '../RuleField';
import { NAME_LIMIT, PROFILE_LIMIT, validName, writeProfiles, type RateProfile } from './profiles';
import { formatRate, mbpsText, parseMbps } from './rates';

interface ProfileEditorProps {
  id: string;
  storageKey: string;
  value: string;
  profiles: RateProfile[];
  onSaved: (profiles: RateProfile[], added?: RateProfile) => void;
}

export function ProfileEditor({ id, storageKey, value, profiles, onSaved }: ProfileEditorProps) {
  const { t } = useTranslation('limits');
  const [name, setName] = useState('');
  const [speed, setSpeed] = useState(() => mbpsText(value));
  const [submitted, setSubmitted] = useState(false);
  const [storageError, setStorageError] = useState(false);
  const trimmed = name.trim();
  const rate = parseMbps(speed);
  const nameError = !validName(trimmed) ? t('invalidName', { max: NAME_LIMIT })
    : profiles.some(profile => profile.name.toLowerCase() === trimmed.toLowerCase()) ? t('duplicateName') : undefined;

  function commit(next: RateProfile[], added?: RateProfile) {
    const saved = writeProfiles(storageKey, profiles, next);
    setStorageError(!saved);
    if (saved) onSaved(next, added);
  }

  function save() {
    setSubmitted(true);
    if (nameError || !rate || profiles.length >= PROFILE_LIMIT) return;
    const added = { name: trimmed, bitsPerSecond: rate };
    commit([...profiles, added], added);
  }

  return (
    <div id={id} className="rt-inset rv-enter space-y-3">
      <p className="text-xs text-muted-foreground">{t('localOnly')}</p>
      {profiles.length < PROFILE_LIMIT ? (
        <div className="flex flex-wrap items-start gap-3">
          <div className="min-w-0 flex-[2_1_11rem]">
            <FormField id={id + '-name'} label={t('name')} error={submitted ? nameError : undefined}>
              <input id={id + '-name'} className="rv-field" autoComplete="off" maxLength={NAME_LIMIT}
                value={name} onChange={e => setName(e.target.value)} placeholder={t('nameExample')} />
            </FormField>
          </div>
          <div className="min-w-0 flex-[1_1_8rem]">
            <FormField id={id + '-rate'} label={t('mbps')} error={submitted && !rate ? t('invalidSpeed') : undefined}>
              <input id={id + '-rate'} className="rv-field tabular-nums" inputMode="decimal"
                value={speed} onChange={e => setSpeed(e.target.value)} placeholder="25" />
            </FormField>
          </div>
          <button type="button" className="rv-btn sm:mt-7" onClick={save}>{t('saveAndApply')}</button>
        </div>
      ) : <p role="status" className="text-xs">{t('full', { max: PROFILE_LIMIT })}</p>}
      {storageError && <p role="alert" className="text-xs text-danger">{t('saveError')}</p>}
      {profiles.length > 0 && (
        <ul className="max-h-48 overflow-y-auto" aria-label={t('saved')}>
          {profiles.map(profile => (
            <li key={profile.name} className="flex items-center gap-2 text-sm">
              <span className="min-w-0 flex-1 break-all">{profile.name}</span>
              <span className="text-muted-foreground tabular-nums">{formatRate(profile.bitsPerSecond, t('unlimited'))}</span>
              <button type="button" className="rv-icon-btn hover:text-danger" aria-label={t('remove', { name: profile.name })}
                onClick={() => commit(profiles.filter(item => item !== profile))}>
                <Trash2 aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
