import { useQuery } from '@tanstack/react-query'
import { get } from '../services/api'
import type { Threats, Filters, Query, Stats, Detail, Matrix, Rule } from '../types'
export const useThreats = (filters: Filters) =>
  useQuery({
    queryKey: ['threats', filters],
    queryFn: () => get<Threats>('/threats', filters),
    refetchInterval: 30000,
  })
export const useStats = (filters: Query) =>
  useQuery({
    queryKey: ['analytics', filters],
    queryFn: () => get<Stats>('/analytics', filters),
    refetchInterval: 30000,
  })
export const useDetail = (id: string) =>
  useQuery({ queryKey: ['detail', id], queryFn: () => get<Detail>('/threats/' + id), enabled: !!id })
export const useMatrix = (filters: Query) =>
  useQuery({ queryKey: ['matrix', filters], queryFn: () => get<Matrix>('/attack-matrix', filters) })
export const useRules = () => useQuery({ queryKey: ['rules'], queryFn: () => get<Rule[]>('/rules') })
