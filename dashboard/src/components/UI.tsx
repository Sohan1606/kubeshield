import { createContext, useContext, type ReactNode, useEffect, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { AlertCircle, Check, ChevronDown, Clock3, Inbox, RefreshCw, X } from 'lucide-react'
import { Dialog, Tooltip } from '@mui/material'
import type { Level, Query, Session, Stats, Threat } from '../types'
import { mutate, newKey } from '../services/api'
import { useImpact } from '../services/impact'
import { tiers, type Tier } from '../types'
import { ImpactText } from './ImpactPreview'

export const severity = (s: number): Level =>
  s >= 9 ? 'Critical' : s >= 6 ? 'High' : s >= 3 ? 'Medium' : 'Low'
export const pretty = (v: string) => v.replace(/_/g, ' ').replace(/^\w/, (m) => m.toUpperCase())
export const duration = (v: number | null) =>
  v === null
    ? '—'
    : v < 1
      ? Math.round(1000 * v) + ' ms'
      : v < 60
        ? v.toFixed(1) + ' s'
        : (v / 60).toFixed(1) + ' min'
export const stamp = (s: number) =>
  new Date(s * 1000).toLocaleString('en-GB', {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
export const tick = (s: number, hours: number) =>
  new Date(s * 1000).toLocaleString(
    'en-GB',
    hours > 24
      ? { month: 'short', day: 'numeric' }
      : { hour: '2-digit', minute: '2-digit', hour12: false },
  )
export const ranges = [
  [1, 'Last hour'],
  [6, 'Last 6 hours'],
  [24, 'Last 24 hours'],
  [168, 'Last 7 days'],
  [720, 'Last 30 days'],
] as const
export type Action = 'ack' | 'escalate' | 'whitelist' | 'false_positive' | 'override'
export const labels: Record<Action, string> = {
  ack: 'Acknowledge',
  escalate: 'Escalate',
  whitelist: 'Allowlist',
  false_positive: 'Mark false positive',
  override: 'Override response',
}
export interface ShellState {
  filters: Query
  stats?: Stats
  session: Session
  online: boolean
  open: (id: string) => void
  notify: (s: string) => void
  action: (a: Action, ids: string[]) => void
  makeRule: (t?: Threat) => void
}
export const Context = createContext<ShellState | null>(null)
export const useShell = () => useContext(Context)!
export function Select({
  value,
  onChange,
  children,
  label,
  icon,
  disabled,
}: {
  value: string | number
  onChange: (s: string) => void
  children: ReactNode
  label: string
  icon?: ReactNode
  disabled?: boolean
}) {
  return (
    <label className="select-field">
      {icon}
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
      >
        {children}
      </select>
      <ChevronDown size={15} />
    </label>
  )
}
export function Severity({ n, number = false }: { n: number; number?: boolean }) {
  return (
    <span className={'severity ' + severity(n)}>
      <i />
      {severity(n)}
      {number && ' · ' + n.toFixed(1)}
    </span>
  )
}
export function Live() {
  const { online } = useShell()
  return (
    <span className={'live ' + (!online ? 'paused' : '')}>
      <i />
      {online ? 'Live' : 'Reconnecting'}
    </span>
  )
}
export function Age({ at }: { at: number }) {
  const [now, set] = useState(Date.now())
  useEffect(() => {
    const i = setInterval(() => set(Date.now()), 15000)
    return () => clearInterval(i)
  }, [])
  const s = Math.max(1, Math.round(now / 1000 - at))
  return (
    <Tooltip title={stamp(at)}>
      <time dateTime={new Date(at * 1000).toISOString()}>
        {s < 60
          ? `${s}s`
          : s < 3600
            ? `${Math.floor(s / 60)}m`
            : s < 86400
              ? `${Math.floor(s / 3600)}h`
              : `${Math.floor(s / 86400)}d`}{' '}
        ago
      </time>
    </Tooltip>
  )
}
export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty">
      <Inbox size={25} />
      <span>{children}</span>
    </div>
  )
}
export function Loading() {
  return (
    <div className="loading" role="status" aria-label="Loading">
      <i />
      <i />
      <i />
    </div>
  )
}
export function Failure({
  retry,
  text = 'Data unavailable. No changes assumed.',
}: {
  retry: () => unknown
  text?: string
}) {
  return (
    <div className="failure" role="alert">
      <AlertCircle size={19} />
      {text}
      <button onClick={retry}>
        <RefreshCw size={14} /> Retry
      </button>
    </div>
  )
}
export function SectionTitle({
  title,
  children,
  detail,
}: {
  title: string
  children?: ReactNode
  detail?: string
}) {
  return (
    <div className="section-title">
      <div>
        <h2>{title}</h2>
        {detail && <p>{detail}</p>}
      </div>
      {children}
    </div>
  )
}
export function ModalHeader({
  title,
  close,
  subtitle,
}: {
  title: string
  close: () => void
  subtitle?: string
}) {
  return (
    <div className="modal-head">
      <div>
        <h2>{title}</h2>
        {subtitle && <p>{subtitle}</p>}
      </div>
      <button type="button" aria-label="Close" className="icon-btn" onClick={close}>
        <X size={19} />
      </button>
    </div>
  )
}
export function ActionDialog({
  request,
  close,
}: {
  request: { action: Action; ids: string[] }
  close: () => void
}) {
  const { notify, session } = useShell(),
    [notes, setNotes] = useState(''),
    [tier, setTier] = useState<Tier>('alert'),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [token] = useState(newKey),
    cache = useQueryClient()
  const { ids, action: a } = request
  const preview = useImpact(a === 'override' ? ids[0] : '')
  const needsPreview = a === 'override' && tier !== 'alert'
  const unknown = needsPreview && (preview.isError || !preview.data || preview.isPaused)
  const help = {
    ack: 'Close the alert for triage. This does not reverse an existing response.',
    escalate: 'Reopen and flag for analyst review. This does not run a stronger enforcement action.',
    whitelist: 'Suppress the same finding for this workload and container for 24 hours.',
    false_positive: 'Close and include in the false-positive report.',
    override:
      session.mode === 'cluster'
        ? 'Queue a manual response for controller review. An enrolled workload may be disrupted.'
        : 'Queue a simulation. No changes will be made to the cluster.',
  }
  async function confirm() {
    if (busy || unknown || (needsPreview && preview.isFetching)) return
    setBusy(true)
    try {
      if (a === 'override')
        await mutate(
          '/response/override',
          { reason: notes, threat_id: ids[0], action: tier },
          'POST',
          {},
          token,
        )
      else await mutate('/threats/bulk', { ids, action: a, notes }, 'POST', {}, token)
      await cache.invalidateQueries()
      notify(
        a === 'override'
          ? 'Response queued for policy review'
          : `${ids.length} alert${ids.length > 1 ? 's' : ''} updated`,
      )
      close()
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }
  return (
    <Dialog open fullWidth maxWidth="xs" onClose={() => !busy && close()}>
      <div className="modal">
        <ModalHeader
          close={() => !busy && close()}
          title={labels[a]}
          subtitle={`${ids.length} selected`}
        />
        <p>{help[a]}</p>
        {a === 'override' && (
          <Select
            value={tier}
            disabled={busy}
            onChange={(v) => setTier(v as Tier)}
            label="Response tier"
          >
            {tiers.map((x, i) => (
              <option key={x} value={x}>
                Tier {i + 1} · {pretty(x)}
              </option>
            ))}
          </Select>
        )}
        {needsPreview &&
          (unknown ? (
            preview.isError || preview.isPaused ? (
              <Failure
                text="Impact unavailable. Check connectivity and retry."
                retry={preview.refetch}
              />
            ) : (
              <p role="status">Checking response impact…</p>
            )
          ) : (
            preview.data && (
              <div className="impact-story" aria-live="polite">
                <p>
                  <strong>
                    {preview.data.namespace}/{preview.data.workload}
                  </strong>{' '}
                  · {preview.data.workload_pods} workload pods observed over 5 min, across{' '}
                  {preview.data.workload_nodes} nodes. Not live Kubernetes state.
                </p>
                <ImpactText tier={tier} data={preview.data} />
              </div>
            )
          ))}
        <label className="input-label">
          Analyst notes {a === 'ack' && '(optional)'}
          <textarea
            autoFocus
            rows={4}
            value={notes}
            maxLength={500}
            onChange={(e) => setNotes(e.target.value)}
          />
        </label>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <div className="modal-buttons">
          <button className="btn" disabled={busy} onClick={close}>
            Cancel
          </button>
          <button
            className="btn primary"
            onClick={confirm}
            disabled={
              busy ||
              unknown ||
              (needsPreview && preview.isFetching) ||
              (a !== 'ack' && notes.trim().length < (a === 'override' ? 8 : 3))
            }
          >
            <Check size={16} />
            {busy ? 'Saving…' : 'Confirm'}
          </button>
        </div>
      </div>
    </Dialog>
  )
}
export const clock = <Clock3 size={16} />
