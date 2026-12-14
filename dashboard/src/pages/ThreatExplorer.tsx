import { Search, X, Plus } from 'lucide-react'
import { useState, useEffect } from 'react'
import { levels, type Filters } from '../types'
import { useThreats } from '../hooks/useThreats'
import { Select, Failure, Loading, labels, pretty, useShell, type Action } from '../components/UI'
import AlertTable from '../components/AlertTable'
function params(): Partial<Filters> {
  const p = new URLSearchParams(location.hash.split('?')[1])
  const q: Partial<Filters> = {}
  for (const k of ['severity', 'status', 'technique', 'action', 'q', 'pod'] as const) {
    const v = p.get(k)
    if (v) q[k] = v
  }
  return q
}
export default function ThreatExplorer() {
  const { filters, action, makeRule, session } = useShell(),
    [extras, update] = useState<Partial<Filters>>(params),
    [text, set] = useState(extras.q || ''),
    [selected, select] = useState<string[]>([])
  const f = { page: 1, size: 15, ...filters, ...extras }
  const rows = useThreats(f)
  function change(ch: Partial<Filters>) {
    select([])
    update((old) => ({ ...old, page: 1, ...ch }))
  }
  useEffect(() => {
    const read = () => {
      const p = params()
      update(p)
      set(p.q || '')
      select([])
    }
    window.addEventListener('hashchange', read)
    return () => window.removeEventListener('hashchange', read)
  }, [])
  useEffect(() => {
    const t = setTimeout(() => {
      if ((extras.q || '') !== text) change({ q: text })
    }, 260)
    return () => clearTimeout(t)
  }, [text, extras.q])
  function clear() {
    set('')
    update({})
    select([])
    history.replaceState(null, '', '#/threats')
  }
  const actions: Action[] = ['ack', 'escalate', 'false_positive']
  if (session.role === 'admin') actions.push('whitelist')
  const current = rows.data?.items.find((r) => selected.includes(r.id))
  return (
    <section className="surface explorer">
      <div className="toolbar">
        <label className="search">
          <Search size={16} />
          <input
            aria-label="Search threats"
            placeholder="Search threats, pods, techniques…"
            maxLength={100}
            value={text}
            onChange={(e) => set(e.target.value)}
          />
        </label>
        <Select value={f.severity || ''} label="Severity" onChange={(severity) => change({ severity })}>
          <option value="">All severities</option>
          {levels.map((l) => (
            <option key={l}>{l}</option>
          ))}
        </Select>
        <Select value={f.status || ''} label="Status" onChange={(status) => change({ status })}>
          <option value="">All statuses</option>
          {['active', 'open', 'acknowledged', 'escalated', 'false_positive', 'whitelisted'].map((s) => (
            <option key={s} value={s}>
              {pretty(s)}
            </option>
          ))}
        </Select>
        <Select value={f.action || ''} label="Response" onChange={(action) => change({ action })}>
          <option value="">All responses</option>
          {['alert', 'restrict', 'quarantine', 'terminate'].map((s) => (
            <option key={s} value={s}>
              {pretty(s)}
            </option>
          ))}
        </Select>
        {(f.status || f.action || f.q || f.technique || f.severity || f.pod) && (
          <button className="text-link" onClick={clear}>
            <X size={14} /> Clear {f.technique || ''}
          </button>
        )}
      </div>
      {selected.length > 0 && (
        <div className="bulk">
          <span>{selected.length} selected</span>
          {actions.map((a) => (
            <button key={a} className="btn" onClick={() => action(a, selected)}>
              {labels[a]}
            </button>
          ))}
          {session.role === 'admin' && current && (
            <button className="btn" onClick={() => makeRule(current)}>
              <Plus size={14} /> Rule from first
            </button>
          )}
        </div>
      )}
      {rows.isLoading ? (
        <Loading />
      ) : rows.isError ? (
        <Failure retry={rows.refetch} />
      ) : (
        rows.data && (
          <AlertTable data={rows.data} filters={f} selected={selected} select={select} change={change} />
        )
      )}
    </section>
  )
}
