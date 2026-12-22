import { useQuery } from '@tanstack/react-query';
import { apiRequest } from '../../api/request';
import { canManageSecurity } from '../auth/access';
import { useSession } from '../auth/useSession';

export interface AgentEndpoint {
  host: string;
  port: number;
}

export interface AgentAddress extends AgentEndpoint {
  alternates: AgentEndpoint[];
}

export interface AgentSettings extends AgentAddress {
  configured: boolean;
  suggested_ip: string | null;
}

const path = '/api/v1/settings/agent';

export function useAgentSettings() {
  const { me, status, error } = useSession();
  const key = ['settings', 'agent', me?.user_id, me?.tenant_id] as const;
  const result = useQuery({
    queryKey: key,
    queryFn: () => apiRequest<AgentSettings>('GET', path),
    enabled: status === 'authenticated' && !error && canManageSecurity(me),
    retry: false,
    staleTime: 15_000,
  });
  return { key, result };
}

export function checkAgentSettings(address: AgentAddress) {
  return apiRequest<AgentSettings>('POST', path + '/check', { body: address });
}

export function saveAgentSettings(address: AgentAddress) {
  return apiRequest<AgentSettings>('PUT', path, { body: address });
}
