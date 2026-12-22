import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router';
import { useTranslation } from 'react-i18next';
import { X } from 'lucide-react';
import type { PanelEventType } from '@/api/client';
import { activeNavItem } from './Navigation';
import { usePanelEvents } from './PanelEvents';
import { ShellDialog } from './ShellDialog';
import type { RelvoNavItem } from './plugins';

const eventLabels: Record<PanelEventType, string | null> = {
  'route.rate': null, 'route.stage_changed': 'routeStatus',
  'route.status': 'routeStatus', 'route.changed': 'routeChanged', route_reactivated: 'routeRestored',
  'node.metrics': 'metrics', 'diag.progress': 'diagnostics', 'reachability.result': 'reachability',
  'ringlog.snapshot': 'snapshot', 'upgrade.status': 'upgrade', 'quota.grant_changed': 'grant',
  'quota.policy_changed': 'policy', quota_alert: 'quotaAlert', quota_exceeded: 'quotaExceeded',
  node_quota_alert: 'nodeAlert', node_quota_no_new: 'nodeLimit', node_quota_fused: 'nodePaused',
  node_quota_restored: 'nodeRestored', 'resync.required': 'resync',
};
type Activity = { id: number; at: number; label: string; page?: string };

export function useSessionActivity(items: RelvoNavItem[]) {
  const { t } = useTranslation('common');
  const { subscribe } = usePanelEvents();
  const client = useQueryClient();
  const location = useLocation();
  const page = activeNavItem(items, location.pathname)?.labelKey
    ?? (location.pathname === '/account/security' ? 'nav.account' : undefined);
  const [activities, setActivities] = useState<Activity[]>([]);
  const sequence = useRef(0);
  const actionPages = useRef(new WeakMap<object, string>());

  useEffect(() => {
    // Only retain timestamps and translated labels for this session. Stream
    // payloads and mutation arguments can contain private configuration.
    const record = (label: string, page?: string) => {
      const entry = { id: ++sequence.current, at: Date.now(), label, page };
      setActivities(rows => {
        const previous = rows[0];
        if (previous?.label === label && !page && entry.at - previous.at < 30_000) return rows;
        return [entry, ...rows.slice(0, 49)];
      });
    };
    const stopEvents = subscribe(event => {
      if (!Object.hasOwn(eventLabels, event.type)) return;
      const label = eventLabels[event.type as PanelEventType];
      if (label) record(label);
    });
    const stopActions = client.getMutationCache().subscribe(event => {
      if (event.type === 'added' && page) actionPages.current.set(event.mutation, page);
      if (event.type !== 'updated') return;
      if (event.action.type === 'success' || event.action.type === 'error') {
        record(event.action.type === 'success' ? 'success' : 'failed', actionPages.current.get(event.mutation));
      }
    });
    return () => { stopEvents(); stopActions(); };
  }, [client, page, subscribe]);

  return activities.map(row => ({
    id: row.id, at: row.at,
    label: (row.page ? t(row.page) + ' · ' : '') + t('studio.event.' + row.label),
  }));
}

export function SessionLog({ activities, close }: { activities: Activity[]; close: () => void }) {
  const { t, i18n } = useTranslation('common');
  return (
    <ShellDialog className="st-events" label={t('studio.logTitle')} onDismiss={close}>
      <section>
        <header>
          <h2>{t('studio.logTitle')}</h2>
          <button type="button" className="rv-icon-btn" aria-label={t('actions.close')} data-initial-focus
            onClick={close}><X size={18} aria-hidden /></button>
        </header>
        {activities.length ? (
          <ol>
            {activities.map(row => (
              <li key={row.id}>
                <span>{row.label}</span>
                <time dateTime={new Date(row.at).toISOString()}>
                  {new Date(row.at).toLocaleTimeString(i18n.language)}
                </time>
              </li>
            ))}
          </ol>
        ) : <p>{t('studio.noEvents')}</p>}
      </section>
    </ShellDialog>
  );
}
