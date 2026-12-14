import { useState } from 'react'
import { Drawer } from '@mui/material'
import { Check, ArrowUpRight, ShieldCheck, File, GitCommitHorizontal, Plus } from 'lucide-react'
import { useDetail } from '../hooks/useThreats'
import { Empty, Failure, Loading, ModalHeader, Severity, useShell, pretty, stamp } from './UI'
import ImpactPreview from './ImpactPreview'
import ProcessTree from './ProcessTree'
import NetworkGraph from './NetworkGraph'
const tabs = ['Summary', 'Impact', 'Event chain', 'Processes', 'Network', 'Files'] as const
export default function ThreatDrawer({ id, close }: { id: string; close: () => void }) {
  const { action, makeRule, session } = useShell(),
    [tab, set] = useState<(typeof tabs)[number]>('Summary')
  const res = useDetail(id),
    t = res.data,
    files = t?.chain.filter((x) => x.path) || []
  const peers = new Set(t?.chain.map((x) => x.peer || x.remote || x.dns).filter(Boolean))
  const admin = session.role === 'admin'
  return (
    <Drawer
      anchor="right"
      open
      onClose={close}
      transitionDuration={matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 230}
    >
      <div className="detail">
        <ModalHeader
          title="Threat details"
          subtitle={t ? stamp(t.timestamp) : undefined}
          close={close}
        />
        {res.isError ? (
          <Failure retry={res.refetch} />
        ) : !t ? (
          <Loading />
        ) : (
          <>
            <div className="detail-intro">
              <div className="row">
                <Severity n={t.severity} number />
                <span className="tag">{pretty(t.status)}</span>
                <span className="tag">{pretty(t.source)}</span>
              </div>
              <h2>{t.title}</h2>
              <p>{t.reason}</p>
              <a className="text-link" href={'#/matrix?technique=' + t.technique} onClick={close}>
                {t.technique} · {t.attack_name} <ArrowUpRight size={14} />
              </a>
            </div>
            <div className="tabs">
              {tabs.map((v) => (
                <button key={v} aria-pressed={tab === v} onClick={() => set(v)}>
                  {v}
                </button>
              ))}
            </div>
            <div className="detail-body" key={tab}>
              {tab === 'Impact' && <ImpactPreview key={t.id} id={t.id} initial={t.response_action} />}
              {tab === 'Summary' && (
                <>
                  <dl>
                    {Object.entries({
                      Namespace: t.pod_info.namespace,
                      Pod: t.pod_info.pod,
                      Node: t.pod_info.node,
                      Container: t.pod_info.container,
                      Image: t.pod_info.image,
                      'Service account': t.pod_info.service_account,
                      Tactic: t.tactic,
                      'Kill chain': t.phase,
                      Response: pretty(t.response_action) + ' · ' + pretty(t.response_status),
                    }).map(([k, v]) => (
                      <div key={k}>
                        <dt>{k}</dt>
                        <dd>{v}</dd>
                      </div>
                    ))}
                  </dl>
                  <div className="advice">
                    <h3>
                      <ShieldCheck size={17} /> Recommended action
                    </h3>
                    <p>{t.recommendation}</p>
                    {t.mitigations.slice(0, 4).map((m) => (
                      <small key={m.id}>
                        {m.id} · {m.name}
                      </small>
                    ))}
                  </div>
                  <h3>Detector evidence</h3>
                  {t.signals.map((s, i) => (
                    <p key={i}>
                      <b>{s.engine}</b> · {s.reason}
                    </p>
                  ))}
                  <h3>Response history</h3>
                  {!t.responses.length && <p>No completed response yet.</p>}
                  {t.responses.map((r, i) => (
                    <div key={i}>
                      <b>
                        {pretty(r.action)} · {pretty(r.status)}
                      </b>
                      <p>{r.rollback_info.plan?.join(' → ')}</p>
                      {r.rollback_info.evidence && <p>Evidence: {r.rollback_info.evidence}</p>}
                    </div>
                  ))}
                  {t.analyst_notes && (
                    <>
                      <h3>Analyst notes</h3>
                      <p>{t.analyst_notes}</p>
                    </>
                  )}
                </>
              )}
              {tab === 'Processes' && (
                <ProcessTree
                  current={t.chain
                    .filter((x) => x.process)
                    .map((x) => `${x.parent || 'init'} → ${x.process}`)}
                />
              )}
              {tab === 'Network' && (
                <>
                  <NetworkGraph flows={[...peers].map((to) => ({ from: t.pod_info.workload, to }))} />
                  {t.chain
                    .filter((e) => e.remote || e.dns || e.peer)
                    .map((e) => (
                      <p key={e.id}>
                        {stamp(e.timestamp)} · {e.peer || e.dns || e.remote} : {e.port} {e.protocol}
                      </p>
                    ))}
                </>
              )}
              {(tab === 'Files' || tab === 'Event chain') && (
                <div className="timeline">
                  {tab === 'Files' && !files.length && <Empty>No file path in this window.</Empty>}
                  {(tab === 'Files' ? files : t.chain).map((e) => (
                    <div key={e.id}>
                      {tab === 'Files' ? <File size={16} /> : <GitCommitHorizontal size={18} />}
                      <div>
                        <small>{stamp(e.timestamp)}</small>
                        <b>
                          {tab === 'Files' ? e.mode : e.event_type} · {e.process || 'kernel'} · PID{' '}
                          {e.pid}
                        </b>
                        <code>{e.path || e.dns || e.remote || e.peer}</code>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            {session.role !== 'viewer' && (
              <div className="drawer-actions">
                <button
                  className="btn primary"
                  onClick={() => action('ack', [id])}
                  disabled={t.status === 'acknowledged'}
                >
                  <Check size={15} /> Acknowledge
                </button>
                <button className="btn" onClick={() => action('escalate', [id])}>
                  Escalate
                </button>
                {admin && (
                  <>
                    <button className="btn" onClick={() => action('override', [id])}>
                      Override
                    </button>
                    <button className="btn" onClick={() => makeRule(t)}>
                      <Plus size={14} /> Rule
                    </button>
                  </>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </Drawer>
  )
}
