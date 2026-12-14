import { ShieldCheck, Info } from 'lucide-react'
import { Tooltip } from '@mui/material'
import { useShell } from './UI'
export default function ClusterHealthScore() {
  const { stats } = useShell()
  const n = stats?.health ?? null
  return (
    <section className="surface score-panel">
      <div className="mini-head">
        <ShieldCheck size={18} />
        <h2>Cluster health</h2>
        <Tooltip title="100 minus the exposure-weighted penalty for the highest active severity per observed pod. Not a certification.">
          <Info size={14} tabIndex={0} />
        </Tooltip>
      </div>
      <div className="health-value">
        {n ?? '—'}
        <span>/ 100</span>
      </div>
      <strong className="health-caption">
        {n === null
          ? 'Awaiting telemetry'
          : n >= 90
            ? 'Healthy'
            : n >= 70
              ? 'Needs attention'
              : 'Elevated risk'}
      </strong>
      <div className="score-track">
        <i style={{ width: (n || 0) + '%' }} />
      </div>
    </section>
  )
}
