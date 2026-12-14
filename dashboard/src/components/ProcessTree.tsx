import { CornerDownRight, Terminal } from 'lucide-react'
import { Empty } from './UI'
export default function ProcessTree({ normal, current }: { normal?: string[]; current: string[] }) {
  const names = [...new Set([...(normal || []), ...current])]
  return names.length ? (
    <div className="process-tree">
      {names.map((x) => {
        const [a, b] = x.split(' → '),
          newEdge = normal && !normal.includes(x),
          missing = !current.includes(x)
        return (
          <div key={x} className={newEdge ? 'new-edge' : missing ? 'absent' : ''}>
            <Terminal size={15} />
            <code>{a}</code>
            <CornerDownRight size={15} />
            <code>{b}</code>
            {normal && <small>{newEdge ? 'New' : missing ? 'Not observed' : 'Expected'}</small>}
          </div>
        )
      })}
    </div>
  ) : (
    <Empty>No process edges observed.</Empty>
  )
}
