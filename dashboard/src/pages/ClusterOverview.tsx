import ClusterHealthScore from '../components/ClusterHealthScore'
import { Active, Posture } from '../components/SeverityGauge'
import ThreatFeed from '../components/ThreatFeed'
import NodeMap from '../components/NodeMap'
import TrendChart from '../components/TrendChart'
export default function ClusterOverview() {
  return (
    <div className="stack">
      <div className="summaries">
        <ClusterHealthScore />
        <Active />
        <Posture />
      </div>
      <div className="split overview">
        <ThreatFeed />
        <NodeMap />
      </div>
      <TrendChart />
    </div>
  )
}
