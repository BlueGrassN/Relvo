import { Megaphone } from 'lucide-react';
import { useEffect, useReducer } from 'react';
import { queryOptions, useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { isUnauthorizedError } from '../auth/authApi';
import {
  listAnnouncements,
  statusKeys,
  STATUS_POLL_INTERVAL_MS,
  type AnnouncementResponse,
} from '../status/statusApi';

interface Audience {
  userId: string;
  workspaceId: string;
}

// Server order is pinned, then newest publication first. The portal is a
// three-item preview, not the full feed: one default page per refresh.
export function portalAnnouncementsQuery({ userId, workspaceId }: Audience) {
  return queryOptions({
    queryKey: [...statusKeys.announcements, 'portal', userId, workspaceId] as const,
    queryFn: async ({ signal }) => {
      const page = await listAnnouncements();
      // The shared adapter has no transport abort option. Discard late
      // responses when the last observer has left this audience.
      signal.throwIfAborted();
      return page;
    },
    retry: false,
    gcTime: 0,
    refetchInterval: STATUS_POLL_INTERVAL_MS,
    refetchIntervalInBackground: false,
  });
}

function latestPins(items: AnnouncementResponse[], workspaceId: string, now: number) {
  return items.filter((item) =>
    item?.pinned === true && (item.workspace_id == null || item.workspace_id === workspaceId) &&
    typeof item.title === 'string' && typeof item.body === 'string' && typeof item.id === 'string' &&
    (item.severity === 'info' || item.severity === 'warning' || item.severity === 'critical') &&
    typeof item.publish_at === 'string' && Date.parse(item.publish_at) <= now &&
    (item.expires_at == null || (typeof item.expires_at === 'string' && Date.parse(item.expires_at) > now)),
  ).slice(0, 3);
}

// Expiry must not depend on a successful poll. Recheck the clock on
// wakeup, including when the deadline exceeds the browser's timer range.
export function scheduleExpiry(deadline: number, refresh: () => void) {
  let timer: ReturnType<typeof setTimeout>;
  const check = () => {
    const delay = deadline - Date.now();
    if (delay <= 0) refresh();
    else timer = setTimeout(check, Math.min(delay, 2_147_483_647));
  };
  check();
  return () => clearTimeout(timer);
}

export function PortalAnnouncements(audience: Audience) {
  const { t } = useTranslation('routes');
  const { t: status, i18n } = useTranslation('status');
  const query = useQuery(portalAnnouncementsQuery(audience));
  const [, refresh] = useReducer((n: number) => n + 1, 0);
  // A failed refetch can retain the old result, even after a 401.
  const items = query.isSuccess && !query.isPlaceholderData ? query.data?.items : undefined;
  const pins = Array.isArray(items) ? latestPins(items, audience.workspaceId, Date.now()) : [];
  const expiry = Math.min(...pins.map((item) => item.expires_at ? Date.parse(item.expires_at) : Infinity));

  useEffect(() => {
    if (!Number.isFinite(expiry)) return;
    const cancel = scheduleExpiry(expiry, refresh);
    document.addEventListener('visibilitychange', refresh);
    return () => {
      cancel();
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [expiry]);

  if (query.isError) {
    return (
      <p role="status" className="text-sm text-muted-foreground">
        {isUnauthorizedError(query.error) ? status('errors.unauthorized') : t('portal.announcementsLoadError')}
      </p>
    );
  }
  if (pins.length === 0) return null;

  const heading = t('portal.latestPinned');
  const dates = new Intl.DateTimeFormat(i18n.language, { dateStyle: 'medium', timeStyle: 'short' });
  return (
    <section aria-label={heading} className="rv-card pt-pins">
      <h2><Megaphone size={18} aria-hidden />{heading}</h2>
      <ul tabIndex={0} className="max-h-64 space-y-2 overflow-auto rounded-md focus-visible:outline-2 focus-visible:outline-primary">
        {pins.map((item) => (
          <li key={item.id} className="space-y-1" data-severity={item.severity}>
            <div className="flex flex-wrap items-baseline gap-2">
              <span className="rv-badge">
                {status(`severity.${item.severity}`)}
              </span>
              <h3 dir="auto" className="min-w-0 font-semibold">{item.title}</h3>
            </div>
            <p dir="auto" className="whitespace-pre-wrap">{item.body}</p>
            <p className="text-xs text-muted-foreground">
              {status('announcementsPanel.publishAt')}{' '}
              <time dateTime={item.publish_at}>{dates.format(Date.parse(item.publish_at))}</time>
              {item.expires_at ? (
                <> · {status('announcementsPanel.expiresAt')}{' '}
                  <time dateTime={item.expires_at}>{dates.format(Date.parse(item.expires_at))}</time>
                </>
              ) : null}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}
