import { useState } from 'react'
import { ArrowUpRight } from 'lucide-react'
import { useShell, SectionTitle, Empty } from './UI'
export default function NodeMap() {
  const nodes = useShell().stats!.nodes
  const [focus, set] = useState('')
  const n = nodes.find((v) => v.node === focus) || [...nodes].sort((a, b) => b.alerts - a.alerts)[0]
  const rows: (typeof nodes)[] = []
  let at = 0
  const w = nodes.length <= 20 ? 5 : 7
  while (at < nodes.length) {
    const count: number = w - (rows.length % 2)
    rows.push(nodes.slice(at, at + count))
    at += count
  }
  return (
    <section className="surface node-panel">
      <SectionTitle title="Node density">
        <span className="tag">{nodes.length} nodes</span>
      </SectionTitle>
      {!nodes.length ? (
        <Empty>No observed nodes.</Empty>
      ) : (
        <>
          <div className="node-scroll">
            <div className={'hive ' + (w === 7 ? 'compact' : '')}>
              {rows.map((row, i) => (
                <div className="hex-row" key={i}>
                  {row.map((v) => {
                    const density = v.alerts === 0 ? 0 : v.alerts === 1 ? 1 : v.alerts === 2 ? 2 : 3
                    return (
                      <button
                        key={v.node}
                        aria-label={`${v.node}: ${v.alerts} active alerts`}
                        className={'hex density' + density + (v === n ? ' focused' : '')}
                        onMouseEnter={() => set(v.node)}
                        onFocus={() => set(v.node)}
                        onClick={() => set(v.node)}
                      >
                        <svg viewBox="0 0 52 58" aria-hidden="true">
                          <path d="M23 2q3-1.5 6 0l19 11q3 1.7 3 5v22q0 3.3-3 5L29 56q-3 1.6-6 0L4 45q-3-1.7-3-5V18q0-3.3 3-5Z" />
                          <text x="26" y="30" textAnchor="middle" dominantBaseline="middle">
                            {v.alerts}
                          </text>
                        </svg>
                      </button>
                    )
                  })}
                </div>
              ))}
            </div>
          </div>
          <div className="density-key">
            <span>0</span>
            {[0, 1, 2, 3].map((k) => (
              <i className={'density' + k} key={k} />
            ))}
            <span>3+ active threats</span>
          </div>
          <a
            className="node-readout"
            href={'#/threats?q=' + encodeURIComponent(n.node) + '&status=active'}
          >
            <div>
              <strong>{n.node}</strong>
              <p>{n.pods} observed pods</p>
            </div>
            <strong>{n.alerts} alerts</strong>
            <ArrowUpRight size={16} />
          </a>
        </>
      )}
    </section>
  )
}
