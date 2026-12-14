import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Dialog } from '@mui/material'
import { Plus, Search, ChevronDown, FileCode2, Trash2, Pencil, Save } from 'lucide-react'
import { useRules, useMatrix } from '../hooks/useThreats'
import {
  Select,
  Empty,
  Loading,
  Failure,
  ModalHeader,
  Severity,
  useShell,
  pretty,
} from '../components/UI'
import type { Rule, Threat } from '../types'
import { mutate, newKey } from '../services/api'
export function RuleEditor({
  threat,
  rule,
  close,
}: {
  threat?: Threat
  rule?: Rule
  close: () => void
}) {
  const { notify, filters } = useShell(),
    cache = useQueryClient(),
    matrix = useMatrix(filters)
  const [busy, set] = useState(false),
    [error, err] = useState(''),
    [remove, del] = useState(false)
  const [id, setId] = useState(rule?.id || ''),
    [name, setName] = useState(rule?.rule || threat?.title || ''),
    [expr, setExpr] = useState(
      rule?.condition ||
        (threat ? `k8s.ns.name = "${threat.pod_info.namespace}" and evt.type = execve` : ''),
    ),
    [output, setOutput] = useState(rule?.output || threat?.reason || ''),
    [tech, setTech] = useState(rule?.technique || threat?.technique || 'T1059.004'),
    [severity, rate] = useState(rule?.severity ?? threat?.severity ?? 4),
    [enabled, enable] = useState(rule?.enabled ?? !threat),
    [key] = useState(newKey)
  async function save(e: FormEvent) {
    e.preventDefault()
    set(true)
    err('')
    try {
      const original = { ...rule } as Partial<Rule>
      delete original.source
      delete original.version
      const data = {
        ...original,
        id,
        rule: name,
        condition: expr,
        output,
        technique: tech,
        severity,
        enabled,
        priority:
          severity >= 9 ? 'ALERT' : severity >= 6 ? 'ERROR' : severity >= 3 ? 'WARNING' : 'NOTICE',
      }
      await mutate(
        '/rules' + (rule ? '/' + rule.id : ''),
        remove ? undefined : data,
        remove ? 'DELETE' : rule ? 'PUT' : 'POST',
        rule ? { 'If-Match': String(rule.version) } : {},
        key,
      )
      await cache.invalidateQueries()
      notify(remove ? 'Rule removed' : 'Policy saved. Detectors reload on the next sync.')
      close()
    } catch (e) {
      err((e as Error).message + ' Check the rule ID, condition and current version.')
      set(false)
    }
  }
  return (
    <Dialog open onClose={() => !busy && close()} fullWidth maxWidth="sm">
      <form className="modal" onSubmit={save}>
        <ModalHeader
          title={remove ? 'Delete rule?' : rule ? 'Edit rule' : 'New detection rule'}
          subtitle={threat ? 'Review the suggested scope before saving.' : undefined}
          close={() => {
            if (!busy) close()
          }}
        />
        {remove ? (
          <p>Remove “{name}” from the detection bundle? Existing alerts will be preserved.</p>
        ) : (
          <>
            <div className="field-grid">
              <label className="input-label">
                Rule ID
                <input
                  required
                  pattern="[a-z][a-z0-9\-]{1,62}"
                  placeholder="unexpected-tool"
                  disabled={!!rule}
                  value={id}
                  onChange={(e) => setId(e.target.value)}
                />
              </label>
              <label className="input-label">
                Name
                <input
                  required
                  minLength={2}
                  maxLength={120}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </label>
            </div>
            <label className="input-label">
              Condition
              <textarea
                required
                rows={3}
                maxLength={1024}
                placeholder="evt.type = execve and proc.name = sh"
                value={expr}
                onChange={(e) => setExpr(e.target.value)}
              />
            </label>
            <label className="input-label">
              Alert description
              <input
                required
                maxLength={360}
                value={output}
                onChange={(e) => setOutput(e.target.value)}
              />
            </label>
            <div className="field-grid">
              <div className="input-label">
                Technique
                <Select value={tech} label="Technique" onChange={setTech}>
                  {matrix.data?.techniques.map((t) => (
                    <option key={t.technique} value={t.technique}>
                      {t.technique} · {t.name}
                    </option>
                  ))}
                </Select>
              </div>
              <label className="input-label">
                Severity · 0–10
                <input
                  required
                  type="number"
                  min={0}
                  max={10}
                  step={0.1}
                  value={severity}
                  onChange={(e) => rate(Number(e.target.value))}
                />
              </label>
            </div>
            <label className="check-row">
              <input type="checkbox" checked={enabled} onChange={(e) => enable(e.target.checked)} />{' '}
              Enable on next sync
            </label>
          </>
        )}
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <div className="modal-buttons">
          {rule && !remove && (
            <button
              type="button"
              className="icon-btn danger"
              aria-label="Delete rule"
              onClick={() => del(true)}
            >
              <Trash2 size={17} />
            </button>
          )}
          <button type="button" className="btn" onClick={() => (remove ? del(false) : close())}>
            Cancel
          </button>
          <button type="submit" className="btn primary" disabled={busy || !matrix.data}>
            {remove ? <Trash2 size={16} /> : <Save size={16} />}
            {busy ? 'Saving…' : remove ? 'Delete' : 'Save rule'}
          </button>
        </div>
      </form>
    </Dialog>
  )
}
export default function Rules() {
  const { session, makeRule } = useShell(),
    q = useRules(),
    [text, set] = useState(''),
    [edit, choose] = useState<Rule>(),
    [active, expand] = useState('')
  const rows =
    q.data?.filter((r) =>
      [r.rule, r.id, r.technique, r.condition].join(' ').toLowerCase().includes(text.toLowerCase()),
    ) || []
  return (
    <section className="surface">
      <div className="toolbar">
        <label className="search">
          <Search size={15} />
          <input
            aria-label="Search rules"
            placeholder="Search rules and conditions…"
            value={text}
            onChange={(e) => set(e.target.value)}
          />
        </label>
        <span className="tag">{rows.length} rules</span>
        {session.role === 'admin' && (
          <button className="btn primary" onClick={() => makeRule()}>
            <Plus size={16} /> Create rule
          </button>
        )}
      </div>
      {q.isLoading ? (
        <Loading />
      ) : q.isError ? (
        <Failure retry={q.refetch} />
      ) : !rows.length ? (
        <Empty>No matching rules.</Empty>
      ) : (
        rows.map((r) => (
          <div className="rule-item" key={r.id}>
            <button
              className="rule-summary"
              onClick={() => expand(active === r.id ? '' : r.id)}
              aria-expanded={r.id === active}
            >
              <FileCode2 size={18} />
              <span className="cell">
                <b>{r.rule}</b>
                <small>
                  {r.id} · {pretty(r.source)} {r.enabled ? '' : ' · Disabled'}
                </small>
              </span>
              <span className="tech-code">{r.technique}</span>
              <Severity n={r.severity ?? 4} />
              <ChevronDown size={17} />
            </button>
            {r.id === active && (
              <div className="rule-content">
                <p>{r.output}</p>
                {r.sequence?.map((s, i) => (
                  <code key={i}>
                    {i + 1}. {s}
                  </code>
                ))}
                <code>{r.condition}</code>
                {(r.sequence?.length || r.distinct) && (
                  <p>
                    Correlation window: {r.within}s{' '}
                    {r.distinct && `· ${r.threshold} distinct ${r.distinct}`}
                  </p>
                )}
                {r.source === 'api' && session.role === 'admin' ? (
                  <button className="btn" onClick={() => choose(r)}>
                    <Pencil size={14} /> Edit rule
                  </button>
                ) : (
                  <small>
                    Managed by {r.source === 'file' ? 'the rule bundle' : 'Kubernetes'} · read only
                  </small>
                )}
              </div>
            )}
          </div>
        ))
      )}
      {edit && <RuleEditor rule={edit} close={() => choose(undefined)} />}
    </section>
  )
}
