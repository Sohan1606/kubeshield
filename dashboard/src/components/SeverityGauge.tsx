import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as ChartTip } from 'recharts'
import { ShieldAlert, Box, ArrowUpRight } from 'lucide-react'
import { levels } from '../types'
import { useShell } from './UI'
export function Active() {
  const s = useShell().stats!
  return (
    <section className="surface active-panel">
      <div className="mini-head">
        <ShieldAlert size={18} />
        <h2>Active threats</h2>
        <a href="#/threats?status=active" aria-label="View active threats">
          <ArrowUpRight size={17} />
        </a>
      </div>
      <div className="health-value">
        {s.active}
        <span>of {s.total} detections</span>
      </div>
      <div className="breakdown">
        {levels.map((l) => (
          <div key={l} className={l} style={{ flex: s.severity[l] || 0 }} />
        ))}
      </div>
      <div className="severity-counts">
        {levels.map((l) => (
          <a key={l} href={`#/threats?severity=${l}&status=active`} className={l}>
            <span>
              <i />
              {l}
            </span>
            <b>{s.severity[l]}</b>
          </a>
        ))}
      </div>
    </section>
  )
}
export function Posture() {
  const s = useShell().stats!
  const groups = [
    { name: 'Clear', value: s.posture.clear, color: 'var(--purple)' },
    { name: 'At risk', value: s.posture.at_risk, color: 'var(--amber)' },
    { name: 'Critical', value: s.posture.critical, color: 'var(--red)' },
  ]
  return (
    <section className="surface posture-panel">
      <div className="mini-head">
        <Box size={18} />
        <h2>Pod posture</h2>
        <a href="#/profiles" aria-label="View profiles">
          <ArrowUpRight size={17} />
        </a>
      </div>
      <div className="posture">
        <div className="donut">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={s.pods ? groups : [{ name: 'No data', value: 1, color: 'var(--border)' }]}
                dataKey="value"
                innerRadius="73%"
                outerRadius="95%"
                startAngle={90}
                endAngle={-270}
                paddingAngle={3}
                cornerRadius={3}
                stroke="none"
                isAnimationActive={false}
              >
                {(s.pods ? groups : [{ name: 'No data', value: 1, color: 'var(--border)' }]).map((g) => (
                  <Cell key={g.name} fill={g.color} />
                ))}
              </Pie>
              <ChartTip
                contentStyle={{
                  background: 'var(--paper)',
                  border: '1px solid var(--border)',
                  borderRadius: 9,
                  fontSize: 12,
                }}
                itemStyle={{ color: 'var(--ink)' }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="donut-mid">
            <b>{s.pods}</b>
            <span>Pods</span>
          </div>
        </div>
        <div className="legend">
          {groups.map((g) => (
            <div key={g.name}>
              <i style={{ background: g.color }} />
              {g.name}
              <b>{g.value}</b>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}
