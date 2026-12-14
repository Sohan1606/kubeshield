import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Search, ChevronRight } from 'lucide-react'
import { get } from '../services/api'
import type { Profile, ProfileSummary, Diff } from '../types'
import { Empty, Failure, Loading, SectionTitle, Select, pretty, useShell, stamp } from '../components/UI'
import NetworkGraph from '../components/NetworkGraph'
import ProcessTree from '../components/ProcessTree'
function View({ profile: pr, list }: { profile: ProfileSummary; list: ProfileSummary[] }) {
  const [compare, setCompare] = useState(''),
    [dim, tab] = useState<'files' | 'dns' | 'syscalls' | 'resources'>('files')
  const q = useQuery({
    queryKey: ['profile', pr.name],
    queryFn: () => get<Profile>('/profiles/' + pr.name),
    refetchInterval: 30000,
  })
  const diff = useQuery({
    queryKey: ['diff', pr.name, compare],
    queryFn: () => get<Diff>(`/profiles/${pr.name}/compare`, { other: compare }),
    enabled: !!compare,
  })
  if (q.isError) return <Failure retry={q.refetch} />
  if (!q.data) return <Loading />
  const d = q.data.profile_data,
    b = d.baseline,
    c = d.current
  const edges = [...new Set([...Object.keys(b.connections), ...Object.keys(c.connections)])]
  const keys = [...new Set([...Object.keys(b[dim]), ...Object.keys(c[dim])])]
  return (
    <div className="stack profile-main">
      <section className="surface">
        <SectionTitle
          title={pr.workload_name}
          detail={`${pr.namespace} / ${pr.container} · ${pr.image}`}
        >
          <span className="tag">
            {pretty(d.status)} · v{pr.version}
          </span>
        </SectionTitle>
        <div className="profile-scores">
          {[
            ['Baseline samples', b.samples],
            ['Current window', c.samples],
            ['Anomaly score', Math.round(d.anomaly * 100) + '%'],
            ['Syscall drift', Math.round(d.drift.syscall_distance * 100) + '%'],
          ].map(([k, v]) => (
            <div key={k}>
              <small>{k}</small>
              <b>{v}</b>
            </div>
          ))}
        </div>
        <div className="mini-chart">
          <h3>Anomaly timeline</h3>
          <ResponsiveContainer width="100%" height={130}>
            <AreaChart data={d.history} margin={{ left: -25, right: 20, top: 15, bottom: 6 }}>
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis
                dataKey="time"
                fontSize={10}
                tickFormatter={(v) => stamp(v).slice(0, 13)}
                stroke="var(--muted)"
                minTickGap={45}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                domain={[0, 1]}
                stroke="var(--muted)"
                fontSize={10}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                labelFormatter={(v) => stamp(Number(v))}
                contentStyle={{ fontSize: 12, background: 'var(--paper)', borderRadius: 10 }}
              />
              <Area
                type="linear"
                isAnimationActive={false}
                dataKey="score"
                strokeWidth={2}
                dot={d.history.length === 1}
                stroke="var(--purple)"
                fill="var(--tint)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </section>
      <div className="split profile-split">
        <section className="surface">
          <SectionTitle title="Process tree diff" detail="Learned vs. current calls" />
          <ProcessTree normal={Object.keys(b.processes)} current={Object.keys(c.processes)} />
        </section>
        <section className="surface">
          <SectionTitle title="Network topology" detail="Dashed edges are new destinations" />
          <NetworkGraph
            flows={edges.map((to) => ({
              from: pr.workload_name,
              to,
              unexpected: !(to in b.connections),
            }))}
          />
        </section>
      </div>
      <section className="surface profile-data">
        <div className="tabs">
          {(['files', 'dns', 'syscalls', 'resources'] as const).map((l) => (
            <button key={l} aria-pressed={dim === l} onClick={() => tab(l)}>
              {l === 'dns' ? 'DNS' : pretty(l)}
            </button>
          ))}
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>{pretty(dim)}</th>
                <th>Baseline</th>
                <th>Current</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k}>
                  <td>
                    <code>{k}</code>
                  </td>
                  {[b, c].map((x, i) => (
                    <td key={i}>
                      {dim === 'resources'
                        ? (x.resources[k]?.mean.toLocaleString() ?? '—')
                        : (x[dim][k] ?? '—')}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!keys.length && <Empty>No observations yet.</Empty>}
        {(b.truncated || c.truncated) && (
          <p className="banner">Some high-cardinality patterns were capped.</p>
        )}
      </section>
      <section className="surface compare">
        <SectionTitle title="Baseline comparison" detail="Select a reference revision or workload." />
        <Select label="Compare workload" value={compare} onChange={setCompare}>
          <option value="">Choose a baseline</option>
          {list
            .filter((l) => l.name !== pr.name)
            .map((x) => (
              <option key={x.name} value={x.name}>
                {x.namespace} / {x.workload_name} · v{x.version}
              </option>
            ))}
        </Select>
        {diff.isError ? (
          <Failure retry={diff.refetch} />
        ) : diff.data ? (
          <p>
            {Math.round(diff.data.syscall_distance * 100)}% syscall distance ·{' '}
            {diff.data.processes.added.length} different process edges ·{' '}
            {diff.data.connections.added.length} different connections
          </p>
        ) : null}
      </section>
    </div>
  )
}
export default function BehavioralProfiles() {
  const { filters } = useShell(),
    [selected, set] = useState(''),
    [text, search] = useState('')
  const q = useQuery({
    queryKey: ['profiles', filters.namespace],
    queryFn: () => get<ProfileSummary[]>('/profiles', { namespace: filters.namespace, limit: 500 }),
    refetchInterval: 30000,
  })
  if (q.isError) return <Failure retry={q.refetch} />
  if (!q.data) return <Loading />
  const list = q.data.filter((p) =>
    (p.workload_name + ' ' + p.namespace + ' ' + p.container).toLowerCase().includes(text.toLowerCase()),
  )
  const current = list.find((x) => x.name === selected) || list[0]
  return (
    <div className="profiles">
      <section className="surface profile-list">
        <SectionTitle title="Workloads">
          <span className="tag">{list.length}</span>
        </SectionTitle>
        <label className="search">
          <Search size={15} />
          <input placeholder="Search workloads…" value={text} onChange={(e) => search(e.target.value)} />
        </label>
        <div className="profile-items">
          {list.map((p) => (
            <button aria-pressed={p.name === current?.name} key={p.name} onClick={() => set(p.name)}>
              <span className="cell">
                <b>{p.workload_name}</b>
                <small>
                  {p.namespace} · v{p.version}
                </small>
              </span>
              <ChevronRight size={15} />
            </button>
          ))}
        </div>
      </section>
      {current ? (
        <View key={current.name} profile={current} list={q.data} />
      ) : (
        <Empty>No matching profiles.</Empty>
      )}
    </div>
  )
}
