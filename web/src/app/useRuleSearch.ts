import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useLocation, useNavigate } from 'react-router';
import { useSession } from '../features/auth/useSession';
import { formatHostPort, listenPorts } from '../features/routes/billing';
import { listRoutes } from '../features/routes/routesApi';
import type { PaletteCommand } from './shellContext';

/** Searching by username, port or host must use the same authorized server filter as the list. */
export function useRuleSearch(term: string, enabled: boolean) {
  const { t } = useTranslation('common');
  const { me, status, error } = useSession();
  const navigate = useNavigate();
  const location = useLocation();
  const workspace = me?.tenant_id ?? undefined;
  const q = term.trim();
  const active = enabled && status === 'authenticated' && !error && me?.role === 'super_admin'
    && !location.state?.workspaceSetup && !!q;
  const result = useQuery({
    queryKey: ['palette-rules', me?.user_id, workspace, q], enabled: active, retry: false, gcTime: 0,
    queryFn: ({ signal }) => listRoutes({ q, workspace_id: workspace, page: 1, per_page: 12 }, signal),
  });
  const commands: PaletteCommand[] = [];
  if (active && result.isSuccess && !result.isPlaceholderData) {
    for (const row of result.data.items) {
      if (workspace && row.workspace_id !== workspace) continue;
      const target = row.targets[0];
      const endpoint = target && formatHostPort(target.host, target.port);
      commands.push({
        id: 'routes.open.' + row.id,
        label: [row.remark || row.external_ref, row.protocol.toUpperCase() + ' ' + listenPorts(row), endpoint].filter(Boolean).join(' · '),
        run: () => void navigate('/routes', { state: { detailId: row.id } }),
      });
    }
    if (result.data.total > result.data.items.length) {
      commands.push({ id: 'routes.results', label: t('command.viewResults', { total: result.data.total }),
        run: () => void navigate('/routes', { state: { ruleSearch: q } }) });
    }
  }
  return { commands, loading: active && result.isPending, error: active && result.isError };
}
