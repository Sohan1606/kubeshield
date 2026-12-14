import { useState } from 'react'
import { useMatrix } from '../hooks/useThreats'
import { Failure, Loading, Select, useShell } from '../components/UI'
import AttackHeatmap from '../components/AttackHeatmap'
export default function AttackMatrix() {
  const { filters } = useShell(),
    [filter, set] = useState('all')
  const query = useMatrix(filters),
    data = query.data
  if (query.isError) return <Failure retry={query.refetch} />
  if (!data) return <Loading />
  return (
    <section className="surface matrix-panel">
      <div className="toolbar">
        <div>
          <h2>
            {data.covered} / {data.total} techniques covered
          </h2>
          <p>ATT&CK v{data.version} · Containers + related Enterprise context</p>
        </div>
        <div className="chart-key">
          <span>
            <i className="very-hot" />
            Detected
          </span>
          <span>
            <i className="covered" />
            Covered
          </span>
          <span>
            <i className="gap" />
            Gap
          </span>
        </div>
        <Select label="Coverage filter" value={filter} onChange={set}>
          <option value="all">All techniques</option>
          <option value="containers">Containers only</option>
          <option value="gaps">Coverage gaps</option>
          <option value="detected">Detected only</option>
        </Select>
      </div>
      <AttackHeatmap data={data} filter={filter} />
    </section>
  )
}
