import { useQuery } from '@tanstack/react-query'
import type { Impact } from '../types'
import { get } from './api'

// Do not turn an incomplete, contradictory or cross-alert response into a
// reassuring zero. A failed estimate never authorizes an action.
function valid(value: unknown, id: string): value is Impact {
  if (!value || typeof value !== 'object') return false
  const d = value as Impact
  return (
    d.threat_id === id &&
    d.window_seconds === 300 &&
    Number.isFinite(d.as_of) &&
    d.as_of > 0 &&
    typeof d.alert_fresh === 'boolean' &&
    ['demo', 'fixture', 'agent'].includes(d.source) &&
    ['matched', 'not_seen', 'identity_changed'].includes(d.target_state) &&
    [d.namespace, d.workload, d.pod, d.node].every(
      (v) => typeof v === 'string' && /^[a-z0-9][a-z0-9.-]{0,252}$/.test(v),
    ) &&
    [d.workload_pods, d.workload_nodes, d.workload_here, d.other_pods, d.other_workloads].every(
      (n) => Number.isSafeInteger(n) && n >= 0,
    ) &&
    d.workload_here <= d.workload_pods &&
    d.workload_nodes <= d.workload_pods &&
    Boolean(d.workload_nodes) === Boolean(d.workload_pods) &&
    Boolean(d.other_workloads) === Boolean(d.other_pods) &&
    d.other_workloads <= d.other_pods &&
    (d.target_state !== 'matched' || d.workload_here > 0)
  )
}

export const useImpact = (id: string) =>
  useQuery({
    queryKey: ['impact', id],
    queryFn: async () => {
      const data = await get<unknown>(`/threats/${encodeURIComponent(id)}/impact`)
      if (!valid(data, id)) throw new Error('Invalid impact estimate')
      return data
    },
    enabled: !!id,
    staleTime: 0,
    refetchInterval: 30000,
    refetchOnMount: 'always',
  })
