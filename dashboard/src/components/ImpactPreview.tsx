import { useState } from 'react'
import { AlertTriangle, Box, Boxes, Eye, RefreshCw, Server } from 'lucide-react'
import { tiers, type Impact, type Tier } from '../types'
import { useImpact } from '../services/impact'

function quantity(n: number, unit: string) {
  return `${n} ${unit}${n === 1 ? '' : 's'}`
}

function explanation(tier: Tier, d: Impact) {
  switch (tier) {
    case 'alert':
      return [
        'Notify without changing workloads',
        'Record the alert. A configured incident service may also receive a notification. Check delivery separately.',
      ]
    case 'restrict':
      return [
        'One pod, possible wider rollout',
        'Restricting egress targets one pod. A seccomp template update can restart other replicas of its Deployment. Verify required destinations and rollout capacity.',
      ]
    case 'quarantine':
      return [
        'The whole service could go offline',
        `Scaling the owning Deployment to zero can stop all its replicas. A cordon on ${d.node} stops ordinary scheduling there; it does not evict the other ${quantity(d.other_pods, 'observed pod')}. Check failover capacity first.`,
      ]
    case 'terminate':
      return [
        'Deletion plus an image-wide block',
        'One pod is the deletion target. Blocking its exact image reference could prevent replacement pods and other workloads from starting. Cluster-wide image use is unknown; verify a replacement path first.',
      ]
  }
}

export function ImpactText({ data, tier }: { data: Impact; tier: Tier }) {
  const [headline, body] = explanation(tier, data)
  const warning = [
    !data.alert_fresh && 'The alert timestamp is outside the last five minutes.',
    data.target_state === 'not_seen' && 'The exact target was not seen in the last five minutes.',
    data.target_state === 'identity_changed' && 'Recent identity data conflicts with this alert.',
  ]
    .filter(Boolean)
    .join(' ')
  return (
    <>
      {warning && (
        <div className="impact-caution" role="status">
          <AlertTriangle size={16} />
          <p>{warning} Verify the target before acting.</p>
        </div>
      )}
      <div className={'impact-note tier-' + tier}>
        <strong>{headline}</strong>
        <p>{body}</p>
      </div>
    </>
  )
}

export default function ImpactPreview({ id, initial }: { id: string; initial: string }) {
  const query = useImpact(id)
  const [tier, choose] = useState<Tier>(tiers.find((t) => t === initial) ?? 'quarantine')
  const d = query.data
  if (query.isError || query.isPaused)
    return (
      <div className="failure" role="alert">
        Impact unknown. No changes made.
        <button onClick={() => void query.refetch()}>
          <RefreshCw size={14} /> Retry
        </button>
      </div>
    )
  if (!d) return <p role="status">Checking recent observations…</p>
  return (
    <section className="impact-preview" aria-label="Response impact">
      <div className="impact-heading">
        <h3>Response impact</h3>
        <span>
          <Eye size={14} />
          Read only
        </span>
      </div>
      <p>
        Compare possible actions for{' '}
        <strong>
          {d.namespace}/{d.workload}
        </strong>
        . This preview cannot queue a response.
      </p>
      <div className="impact-tiers" role="group" aria-label="Compare response tiers">
        {tiers.map((t) => (
          <button key={t} aria-pressed={t === tier} onClick={() => choose(t)}>
            {t}
          </button>
        ))}
      </div>
      <div className="impact-observations">
        <div>
          <Boxes size={17} />
          <b>{d.workload_pods}</b>
          <span>Workload pods</span>
        </div>
        <div>
          <Server size={17} />
          <b>{d.workload_nodes}</b>
          <span>Nodes in use</span>
        </div>
        <div>
          <Box size={17} />
          <b>{d.other_workloads}</b>
          <span>Other workloads on node</span>
        </div>
      </div>
      <p>
        On <strong>{d.node}</strong>: {quantity(d.workload_here, 'pod')} from this workload and{' '}
        {quantity(d.other_pods, 'pod')} from other workloads.
      </p>
      <div className="impact-story" aria-live="polite">
        <ImpactText data={d} tier={tier} />
      </div>
      <div className="impact-foot">
        <small>
          {d.source === 'agent' ? 'Observed' : 'Synthetic'} · Last 5 min ·{' '}
          {new Date(d.as_of * 1000).toLocaleTimeString('en-GB')}
        </small>
        <button
          onClick={() => void query.refetch()}
          aria-label="Refresh impact"
          disabled={query.isFetching}
        >
          <RefreshCw size={14} />
        </button>
      </div>
      <small>
        Counts reflect recent pod UIDs, not live replica status, ownership or policy approval. Missing
        telemetry never proves zero impact.
      </small>
    </section>
  )
}
