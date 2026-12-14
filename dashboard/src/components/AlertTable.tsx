import { useMemo } from 'react'
import { useReactTable, getCoreRowModel, type ColumnDef, flexRender } from '@tanstack/react-table'
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight } from 'lucide-react'
import { Severity, pretty, stamp, useShell, Empty, Age } from './UI'
import type { Threats, Filters, Threat } from '../types'
interface Props {
  data: Threats
  filters: Filters
  change: (x: Partial<Filters>) => void
  selected: string[]
  select: (v: string[]) => void
}
export default function AlertTable({ data, filters: f, change, selected, select }: Props) {
  const { session, open } = useShell(),
    ids = data.items.map((t) => t.id),
    all = ids.length > 0 && ids.every((id) => selected.includes(id))
  const cols = useMemo<ColumnDef<Threat>[]>(
    () => [
      {
        id: 'timestamp',
        header: 'Time',
        cell: ({ row: { original: t } }) => (
          <div className="cell">
            <Age at={t.timestamp} />
            <small>{stamp(t.timestamp).slice(0, 12)}</small>
          </div>
        ),
      },
      {
        id: 'title',
        header: 'Detection',
        cell: ({ row: { original: t } }) => (
          <div className="cell">
            <button className="cell-title" onClick={() => open(t.id)}>
              {t.title}
            </button>
            <small>
              {pretty(t.engine)} · {pretty(t.status)}
            </small>
          </div>
        ),
      },
      {
        id: 'severity',
        header: 'Severity',
        cell: ({ row: { original: t } }) => <Severity n={t.severity} />,
      },
      {
        id: 'pod',
        header: 'Namespace / pod',
        cell: ({ row: { original: t } }) => (
          <div className="cell">
            <b>{t.pod_info.namespace}</b>
            <small title={t.pod_info.pod}>{t.pod_info.pod}</small>
          </div>
        ),
      },
      {
        id: 'technique',
        header: 'ATT&CK',
        cell: ({ row: { original: t } }) => <span className="tech-code">{t.technique}</span>,
      },
      {
        id: 'action',
        header: 'Response',
        cell: ({ row: { original: t } }) => (
          <div className="cell">
            <b>{pretty(t.response_action)}</b>
            <small>{pretty(t.response_status)}</small>
          </div>
        ),
      },
    ],
    [open],
  )
  const table = useReactTable({
    data: data.items,
    columns: cols,
    getCoreRowModel: getCoreRowModel(),
    getRowId: (r) => r.id,
    manualPagination: true,
    manualSorting: true,
  })
  const max = Math.max(1, Math.ceil(data.total / f.size))
  const selectable = session.role !== 'viewer'
  return (
    <>
      <div className="table-scroll">
        <table className="alerts">
          <thead>
            {table.getHeaderGroups().map((g) => (
              <tr key={g.id}>
                {selectable && (
                  <th>
                    <input
                      aria-label="Select page"
                      type="checkbox"
                      checked={all}
                      onChange={() => select(all ? [] : ids)}
                    />
                  </th>
                )}
                {g.headers.map((h) => {
                  const sortable = ['timestamp', 'severity', 'title'].includes(h.id),
                    active = (f.sort || 'timestamp') === h.id,
                    text = flexRender(h.column.columnDef.header, h.getContext())
                  return (
                    <th key={h.id} aria-sort={active ? (f.asc ? 'ascending' : 'descending') : undefined}>
                      {sortable ? (
                        <button onClick={() => change({ sort: h.id, asc: active ? !f.asc : false })}>
                          {text}
                          {active ? (
                            f.asc ? (
                              <ArrowUp size={13} />
                            ) : (
                              <ArrowDown size={13} />
                            )
                          ) : (
                            <ArrowUpDown size={12} />
                          )}
                        </button>
                      ) : (
                        text
                      )}
                    </th>
                  )
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {table.getRowModel().rows.map((row) => (
              <tr
                key={row.id}
                className={selected.includes(row.id) ? 'selected' : ''}
                onClick={() => open(row.id)}
              >
                {selectable && (
                  <td onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      aria-label={'Select ' + row.original.title}
                      checked={selected.includes(row.id)}
                      onChange={() =>
                        select(
                          selected.includes(row.id)
                            ? selected.filter((v) => v !== row.id)
                            : [...selected, row.id],
                        )
                      }
                    />
                  </td>
                )}
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!ids.length && <Empty>No matching alerts.</Empty>}
      <div className="pagination">
        <span>
          {data.total
            ? `${(f.page - 1) * f.size + 1}–${Math.min(data.total, f.page * f.size)} of ${data.total}`
            : '0'}{' '}
          alerts
        </span>
        <span>
          Page {f.page} of {max}
        </span>
        <button
          className="icon-btn"
          aria-label="Previous page"
          disabled={f.page <= 1}
          onClick={() => change({ page: f.page - 1 })}
        >
          <ChevronLeft size={16} />
        </button>
        <button
          className="icon-btn"
          aria-label="Next page"
          disabled={f.page >= max}
          onClick={() => change({ page: f.page + 1 })}
        >
          <ChevronRight size={16} />
        </button>
      </div>
    </>
  )
}
