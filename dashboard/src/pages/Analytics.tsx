import { FileDown, Table2 } from 'lucide-react'
import { useState } from 'react'
import TrendChart from '../components/TrendChart'
import { useShell, SectionTitle, duration, Empty } from '../components/UI'
import { download } from '../services/api'
function Rankings({ rows, title }: { rows: [string, number][]; title: string }) {
  return (
    <section className="surface ranks">
      <SectionTitle title={title} />
      {rows.length === 0 ? (
        <Empty>No detections.</Empty>
      ) : (
        rows.map(([k, v]) => (
          <a key={k} href={'#/threats?q=' + encodeURIComponent(k.split('/').pop()!)}>
            <span>{k}</span>
            <div>
              <i style={{ width: (100 * v) / rows[0][1] + '%' }} />
            </div>
            <b>{v}</b>
          </a>
        ))
      )}
    </section>
  )
}
export default function Analytics() {
  const { stats, session, filters, notify } = useShell(),
    s = stats!
  const [busy, set] = useState('')
  async function run(fmt: 'pdf' | 'csv') {
    set(fmt)
    try {
      await download(fmt, filters)
    } catch (e) {
      notify((e as Error).message)
    } finally {
      set('')
    }
  }
  return (
    <div className="stack">
      <div className="summaries">
        {[
          ['Mean time to detect', duration(s.mttd), `${s.total} detections`],
          ['Mean time to respond', duration(s.mttr), `${s.response_count} completed outcomes`],
          [
            'False-positive rate',
            s.false_positive_rate === null ? '—' : s.false_positive_rate + '%',
            `${s.reviewed} reviewed alerts`,
          ],
        ].map(([k, v, n]) => (
          <section className="surface metric" key={k}>
            <h2>{k}</h2>
            <b>{v}</b>
            <p>{n}</p>
          </section>
        ))}
      </div>
      <TrendChart lines />
      <div className="split">
        <Rankings rows={s.namespaces} title="Top targeted namespaces" />
        <Rankings rows={s.workloads} title="Top targeted workloads" />
      </div>
      <section className="surface export">
        <div>
          <h2>Security report</h2>
          <p>
            Current period and namespace ·{' '}
            {session.mode === 'demo'
              ? 'Synthetic events and simulated outcomes'
              : 'Observed runtime telemetry'}
          </p>
        </div>
        {session.role === 'viewer' ? (
          <span className="tag">Analyst access required</span>
        ) : (
          <>
            <button className="btn" disabled={!!busy} onClick={() => run('csv')}>
              <Table2 size={16} />
              {busy === 'csv' ? 'Preparing…' : 'Export CSV'}
            </button>
            <button className="btn primary" disabled={!!busy} onClick={() => run('pdf')}>
              <FileDown size={16} />
              {busy === 'pdf' ? 'Preparing…' : 'Export PDF'}
            </button>
          </>
        )}
      </section>
    </div>
  )
}
