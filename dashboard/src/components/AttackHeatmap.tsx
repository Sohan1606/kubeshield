import { useState } from 'react'
import { Drawer } from '@mui/material'
import { ArrowUpRight } from 'lucide-react'
import type { Matrix, Technique } from '../types'
import { useThreats } from '../hooks/useThreats'
import { Empty, Failure, Loading, ModalHeader, useShell, Severity, Age } from './UI'
function Related({ item, close }: { item: Technique; close: () => void }) {
  const { filters, open } = useShell(),
    q = useThreats({ ...filters, technique: item.technique, size: 20, page: 1 })
  return (
    <Drawer anchor="right" open onClose={close}>
      <div className="detail matrix-detail">
        <ModalHeader
          title={item.name}
          subtitle={item.technique + ' · ' + (item.native ? 'Containers' : 'Enterprise context')}
          close={close}
        />
        <div className="detail-body">
          <div className="row">
            <span className="tag">{item.covered ? 'Detector configured' : 'Coverage gap'}</span>
            <span className="tag">{item.count} detections</span>
          </div>
          <p>{item.tactics.join(' / ')}</p>
          <h3>Mitigations</h3>
          {item.mitigations.length ? (
            item.mitigations.map((v) => (
              <p key={v.id}>
                {v.id} · {v.name}
              </p>
            ))
          ) : (
            <p>No mapped mitigation in this release.</p>
          )}
          <h3>Related alerts</h3>
          {q.isError ? (
            <Failure retry={q.refetch} />
          ) : q.isLoading ? (
            <Loading />
          ) : !q.data?.items.length ? (
            <Empty>No related alerts in this period.</Empty>
          ) : (
            q.data.items.map((t) => (
              <button
                className="related"
                key={t.id}
                onClick={() => {
                  close()
                  open(t.id)
                }}
              >
                <b>{t.title}</b>
                <Severity n={t.severity} />
                <Age at={t.timestamp} />
              </button>
            ))
          )}
          <a className="text-link" href={'#/threats?technique=' + item.technique}>
            Open all in explorer <ArrowUpRight size={15} />
          </a>
        </div>
      </div>
    </Drawer>
  )
}
export default function AttackHeatmap({ data, filter }: { data: Matrix; filter: string }) {
  const [code, set] = useState(new URLSearchParams(location.hash.split('?')[1]).get('technique') || '')
  const selected = data.techniques.find((t) => t.technique === code)
  const visible = data.techniques.filter((t) =>
    filter === 'gaps'
      ? !t.covered
      : filter === 'detected'
        ? t.count > 0
        : filter === 'containers'
          ? t.native
          : true,
  )
  return (
    <>
      {!visible.length ? (
        <Empty>No techniques for this filter.</Empty>
      ) : (
        <div className="matrix-scroll">
          <div className="matrix-grid">
            {data.tactics.map((t) => {
              const rows = visible.filter((v) => v.tactics.includes(t))
              if (rows.length === 0) return null
              return (
                <div key={t} className="tactic">
                  <div className="tactic-title">
                    {t}
                    <span>{rows.length}</span>
                  </div>
                  {[...rows]
                    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
                    .map((row) => (
                      <button
                        key={row.technique}
                        className={
                          'tech-tile ' +
                          (row.count > 4 ? 'very-hot' : row.count ? 'hot' : !row.covered ? 'gap' : '')
                        }
                        onClick={() => set(row.technique)}
                      >
                        <small>
                          {row.technique}
                          <b>{row.count || ''}</b>
                        </small>
                        {row.name}
                      </button>
                    ))}
                </div>
              )
            })}
          </div>
        </div>
      )}
      {selected && <Related item={selected} close={() => set('')} />}
    </>
  )
}
