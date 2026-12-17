import { ArrowUpRight, Laptop, Search } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useSession } from '../../auth/useSession';
import { Sessions } from './Sessions';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function SessionSearch({ selected }: { selected: string }) {
  const { t } = useTranslation('settings');
  const { me } = useSession();
  const [value, setValue] = useState(selected);
  const [error, setError] = useState(false);
  const [target, setTarget] = useState(selected);
  const normalized = value.trim().toLowerCase();

  return (
    <section className="rv-card" id="session-search" tabIndex={-1}>
      <header className="rv-card-head">
        <h2><Laptop aria-hidden />{t('users.sessionSearch')}</h2>
      </header>
      <div className="account-body">
        <form className="space-y-2" onSubmit={(event) => {
          event.preventDefault();
          if (!uuid.test(normalized)) return setError(true);
          setTarget(normalized);
        }}>
          <label className="rv-label" htmlFor="find-user">{t('settings.account.userId')}</label>
          <div className="flex flex-wrap items-center gap-2">
            <input id="find-user" className="rv-field min-w-0 flex-1" autoComplete="off"
              value={value} required placeholder={t('users.pasteId')} aria-invalid={error}
              aria-describedby="find-user-hint" onChange={(event) => {
                setValue(event.target.value);
                setTarget('');
                setError(false);
              }} />
            <button type="submit" className="rv-btn rv-primary"><Search aria-hidden />{t('users.search')}</button>
          </div>
          <p id="find-user-hint">{t('users.sessionHint')}</p>
          {error && <p role="alert" className="text-sm text-danger">{t('users.invalidId')}</p>}
        </form>
        {!target || target === me?.user_id.toLowerCase()
          ? <Link to="/account/security?section=sessions" className="account-shortcut">
              {t('users.mySessions')}<ArrowUpRight size={15} aria-hidden />
            </Link>
          : <Sessions key={target} userId={target} />}
      </div>
    </section>
  );
}
