import { ArrowRight, Check, ChevronRight, DatabaseBackup, FileUp, LoaderCircle, Network, Plus, Server } from 'lucide-react';
import { Link } from 'react-router';
import { useTranslation } from 'react-i18next';
import { DashboardArt } from './DashboardArt';

export type SetupTask = 'node' | 'offline' | 'checking' | 'group' | 'groupError' | 'route';

export function GettingStarted({ task, groupId, online, retry }: {
  task: SetupTask;
  groupId?: string;
  online: number;
  retry: () => void;
}) {
  const { t } = useTranslation('settings');
  const start = 'dashboard.setup.';
  const first = task === 'node' || task === 'offline';
  const steps = [first ? 'server' : 'connected', 'forward', 'copy'];
  const path = task === 'node' ? '/nodes?create=1' : task === 'offline' ? '/nodes'
    : task === 'route' ? '/routes?create=1' : '/nodes?tab=groups';
  return (
    <div className="ov-setup">
      <section className="rv-card ov-guide">
        <div className="ov-fleet ov-welcome">
          <DashboardArt />
          <div>
            <p className="ov-progress">{t(start + 'progress', { step: first ? 1 : 2 })}</p>
            <h2>{t(start + task)}</h2>
            <p>{t(start + task + 'Hint', { count: online })}</p>
            {task === 'checking' ? <LoaderCircle size={20} className="animate-spin" aria-hidden /> :
              <div className="flex flex-wrap items-center gap-3">
                <Link className="rv-btn rv-primary" to={path} state={groupId ? { ingressGroupId: groupId, firstRule: true } : undefined}>
                  {task === 'node' || task === 'route' ? <Plus aria-hidden /> : <ArrowRight aria-hidden />}
                  {t(start + task + 'Action')}
                </Link>
                {task === 'groupError' && <button type="button" className="rv-btn" onClick={retry}>{t('dashboard.states.retry')}</button>}
              </div>}
          </div>
        </div>
        <ol className="ov-path">
          {steps.map((step, i) => {
            const done = !first && i === 0;
            return <li key={i} aria-current={i === (first ? 0 : 1) ? 'step' : undefined} data-done={done || undefined}>
              <span>{done ? <Check size={17} aria-hidden /> : i + 1}</span>
              <div>
                <h3>{t(start + step)}</h3>
                <p>{t(start + step + 'Info', { count: online })}</p>
              </div>
            </li>;
          })}
        </ol>
      </section>
      <div className="ov-links">
        {[
          { id: 'import', icon: FileUp, path: '/import' },
          { id: 'backup', icon: DatabaseBackup, path: '/backup?tab=restore' },
          ...(task !== 'node' ? [{ id: 'nodes', icon: Server, path: '/nodes' }] : []),
          ...(task === 'group' ? [{ id: 'newGroup', icon: Network, path: '/nodes?tab=groups&create=1' }] : []),
        ].map(({ id, icon: Icon, path }) =>
          <Link key={id} className="rv-card" to={path}>
            <span className="ov-icon"><Icon size={19} aria-hidden /></span>
            <div><h3>{t(start + id)}</h3><p>{t(start + id + 'Hint')}</p></div>
            <ChevronRight size={17} aria-hidden />
          </Link>)}
      </div>
    </div>
  );
}
