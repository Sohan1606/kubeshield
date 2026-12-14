import {
  AreaChart,
  Area,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'
import { levels } from '../types'
import { useShell, SectionTitle, tick, stamp, Empty } from './UI'
const colors = ['var(--red)', 'var(--orange)', 'var(--amber)', 'var(--blue)']
export default function TrendChart({ lines = false }: { lines?: boolean }) {
  const s = useShell().stats!
  const axes = (
    <>
      <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 5" />
      <XAxis
        dataKey="time"
        tickFormatter={(x) => tick(Number(x), s.hours)}
        stroke="var(--muted)"
        tickLine={false}
        axisLine={false}
        tickMargin={12}
        fontSize={11}
        minTickGap={26}
      />
      <YAxis
        width={30}
        axisLine={false}
        tickLine={false}
        fontSize={11}
        stroke="var(--muted)"
        allowDecimals={false}
      />
      <Tooltip
        labelFormatter={(n) => stamp(Number(n))}
        contentStyle={{
          background: 'var(--paper)',
          color: 'var(--ink)',
          border: '1px solid var(--border)',
          borderRadius: 10,
          fontSize: 12,
        }}
      />
    </>
  )
  return (
    <section className="surface trend">
      <SectionTitle title="Threat activity">
        {lines ? (
          <div className="chart-key">
            {levels.map((l, i) => (
              <span key={l}>
                <i style={{ background: colors[i] }} />
                {l}
              </span>
            ))}
          </div>
        ) : (
          <a href="#/reports" className="text-link">
            Full report →
          </a>
        )}
      </SectionTitle>
      {s.total === 0 ? (
        <Empty>No detections recorded.</Empty>
      ) : (
        <div className="trend-area">
          <ResponsiveContainer width="100%" height="100%">
            {lines ? (
              <LineChart data={s.trend} margin={{ bottom: 8, top: 6, right: 10 }}>
                {axes}
                {levels.map((l, i) => (
                  <Line
                    type="monotone"
                    key={l}
                    isAnimationActive={false}
                    dataKey={l}
                    strokeWidth={2}
                    stroke={colors[i]}
                    dot={false}
                  />
                ))}
              </LineChart>
            ) : (
              <AreaChart data={s.trend} margin={{ bottom: 8, top: 6, right: 10 }}>
                {axes}
                <defs>
                  <linearGradient id="fade" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0" stopColor="var(--purple)" stopOpacity={0.3} />
                    <stop offset="1" stopColor="var(--purple)" stopOpacity={0.01} />
                  </linearGradient>
                </defs>
                <Area
                  type="monotone"
                  name="Threats"
                  isAnimationActive={false}
                  dataKey="total"
                  stroke="var(--purple)"
                  strokeWidth={2.5}
                  fill="url(#fade)"
                />
              </AreaChart>
            )}
          </ResponsiveContainer>
        </div>
      )}
    </section>
  )
}
