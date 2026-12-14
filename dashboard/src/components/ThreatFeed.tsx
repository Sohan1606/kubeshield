import {
  ArrowRight,
  ChevronRight,
  Terminal,
  FolderKey,
  Network,
  ShieldAlert,
  Cpu,
  KeyRound,
  Boxes,
  ScanLine,
} from 'lucide-react'
import { useThreats } from '../hooks/useThreats'
import { Age, Empty, Failure, Loading, Severity, SectionTitle, useShell, severity } from './UI'
export function ThreatIcon({ id }: { id: string }) {
  const Icon =
    (
      {
        'T1059.004': Terminal,
        'T1552.001': FolderKey,
        T1021: Network,
        T1046: ScanLine,
        T1496: Cpu,
        T1078: KeyRound,
        T1611: Boxes,
      } as Record<string, typeof Terminal>
    )[id] || ShieldAlert
  return <Icon size={17} />
}
export default function ThreatFeed() {
  const { open, filters, online } = useShell()
  const rows = useThreats({ ...filters, page: 1, size: 6 })
  return (
    <section className="surface feed">
      <SectionTitle title="Threat feed">
        <a className="text-link" href="#/threats">
          View all <ArrowRight size={15} />
        </a>
      </SectionTitle>
      {!online && <p className="banner">Live feed reconnecting. Polling every 30s.</p>}
      {rows.isLoading ? (
        <Loading />
      ) : rows.isError ? (
        <Failure retry={rows.refetch} />
      ) : !rows.data?.items.length ? (
        <Empty>No alerts for this range.</Empty>
      ) : (
        <div>
          {rows.data.items.map((t) => (
            <button className="feed-row" key={t.id} onClick={() => open(t.id)}>
              <span className={'feed-icon ' + severity(t.severity)}>
                <ThreatIcon id={t.technique} />
              </span>
              <span className="feed-main">
                <strong>{t.title}</strong>
                <small>
                  {t.pod_info.namespace} <span>/</span> {t.pod_info.pod}
                </small>
              </span>
              <span className="tech-code">{t.technique}</span>
              <Severity n={t.severity} />
              <Age at={t.timestamp} />
              <ChevronRight size={15} />
            </button>
          ))}
        </div>
      )}
    </section>
  )
}
