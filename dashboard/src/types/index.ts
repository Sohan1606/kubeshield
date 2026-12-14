export const pages = ['overview', 'threats', 'matrix', 'profiles', 'reports', 'rules'] as const
export type Page = (typeof pages)[number]
export const levels = ['Critical', 'High', 'Medium', 'Low'] as const
export type Level = (typeof levels)[number]
export type Role = 'viewer' | 'analyst' | 'admin'
export type Session = {
  mode: 'demo' | 'cluster' | 'lab'
  authenticated: boolean
  role: Role | null
  subject: string | null
  enforcement: boolean
  cluster: string
  models: boolean
}
export type Identity = {
  pod: string
  namespace: string
  pod_uid: string
  container: string
  node: string
  workload: string
  image: string
  service_account: string
  revision: string
}
export type Trace = {
  id: string
  timestamp: number
  event_type: string
  process: string
  parent: string
  path: string
  mode: string
  pid: number
  ppid: number
  port: number
  peer: string
  protocol: string
  remote: string
  dns: string
}
export type Signal = {
  title: string
  technique: string
  reason: string
  severity: number
  engine: string
  rule_id: string
}
export type Threat = Signal & {
  id: string
  timestamp: number
  status: string
  response_action: string
  response_status: string
  pod_info: Identity
  attack_name: string
  tactic: string
  phase: string
  analyst_notes: string
  source: string
  profile: string
  detected_at: number
  responded_at: number | null
}
export type Detail = Threat & {
  chain: Trace[]
  signals: Signal[]
  mitigations: { id: string; name: string }[]
  recommendation: string
  responses: {
    action: string
    status: string
    timestamp: number
    rollback_info: { plan?: string[]; evidence?: string }
  }[]
}
export type NodeHealth = { node: string; alerts: number; max: number; pods: number }
export type Point = { time: number; total: number } & Record<Level, number>
export type Stats = {
  time: number
  hours: number
  health: number | null
  pods: number
  nodes: NodeHealth[]
  severity: Record<Level, number>
  posture: { clear: number; at_risk: number; critical: number }
  active: number
  total: number
  trend: Point[]
  namespaces: [string, number][]
  workloads: [string, number][]
  available_namespaces: string[]
  mttd: number | null
  mttr: number | null
  false_positive_rate: number | null
  reviewed: number
  partial: boolean
  response_count: number
}
export type Query = { hours: number; namespace: string }
export type Filters = Query & {
  page: number
  size: number
  severity?: string
  status?: string
  technique?: string
  q?: string
  action?: string
  sort?: string
  asc?: boolean
  pod?: string
}
export type Threats = { items: Threat[]; total: number; page: number; size: number }
export type ProfileSummary = {
  name: string
  namespace: string
  workload_name: string
  container: string
  revision: string
  version: number
  created_at: number
  updated_at: number
  status: string
  image: string
  anomaly: number
  samples: number
  added: number
}
export type Counters = Record<string, number>
export type Patterns = {
  processes: Counters
  files: Counters
  connections: Counters
  dns: Counters
  syscalls: Counters
  resources: Record<string, { mean: number }>
  samples: number
  truncated: boolean
}
export type Diff = {
  processes: { added: string[]; removed: string[] }
  connections: { added: string[]; removed: string[] }
  syscall_distance: number
}
export type Profile = ProfileSummary & {
  profile_data: {
    image: string
    baseline: Patterns
    current: Patterns
    learning_until: number
    status: string
    anomaly: number
    history: { time: number; score: number }[]
    drift: Diff
    revision_drift: Partial<Diff>
  }
}
export type Technique = {
  technique: string
  name: string
  tactics: string[]
  covered: boolean
  count: number
  native: boolean
  mitigations: { id: string; name: string }[]
}
export type Matrix = {
  tactics: string[]
  techniques: Technique[]
  covered: number
  total: number
  version: string
}
export type Rule = {
  id: string
  rule: string
  condition: string
  technique: string
  output: string
  severity: number | null
  priority: string
  enabled: boolean
  version: number
  source: 'file' | 'api' | 'crd'
  sequence?: string[]
  within?: number
  distinct?: string
  threshold?: number
}

export const tiers = ['alert', 'restrict', 'quarantine', 'terminate'] as const
export type Tier = (typeof tiers)[number]
export type Impact = {
  threat_id: string
  source: 'demo' | 'fixture' | 'agent'
  namespace: string
  pod: string
  workload: string
  node: string
  as_of: number
  window_seconds: 300
  alert_fresh: boolean
  target_state: 'matched' | 'not_seen' | 'identity_changed'
  workload_pods: number
  workload_nodes: number
  workload_here: number
  other_pods: number
  other_workloads: number
}
