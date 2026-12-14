import { useEffect, useState, useMemo, type FormEvent } from 'react'
import { QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query'
import { ThemeProvider, createTheme, Snackbar, Tooltip, Drawer } from '@mui/material'
import {
  LayoutDashboard,
  ShieldAlert,
  Grid3x3,
  Workflow,
  ChartNoAxesCombined,
  ScrollText,
  PanelLeft,
  Menu,
  Moon,
  Sun,
  Bell,
  Layers3,
  LogOut,
  ChevronRight,
  Mountain,
  ArrowUpRight,
  LockKeyhole,
  Boxes,
  RefreshCw,
  X,
} from 'lucide-react'
import '@fontsource-variable/inter/index.css'
import './console.css'
import { get, mutate, ApiError } from './services/api'
import { pages, type Page, type Session, type Threat } from './types'
import {
  Context,
  ranges,
  Loading,
  Failure,
  Select,
  Live,
  ActionDialog,
  clock,
  type Action,
} from './components/UI'
import { useWebSocket } from './hooks/useWebSocket'
import { useStats } from './hooks/useThreats'
import ThreatDrawer from './components/ThreatDrawer'
import ClusterOverview from './pages/ClusterOverview'
import ThreatExplorer from './pages/ThreatExplorer'
import AttackMatrix from './pages/AttackMatrix'
import BehavioralProfiles from './pages/BehavioralProfiles'
import Analytics from './pages/Analytics'
import Rules, { RuleEditor } from './pages/Rules'

const nav = {
  overview: { title: 'Cluster overview', icon: LayoutDashboard, body: ClusterOverview },
  threats: { title: 'Threat explorer', icon: ShieldAlert, body: ThreatExplorer },
  matrix: { title: 'ATT&CK matrix', icon: Grid3x3, body: AttackMatrix },
  profiles: { title: 'Behavioral profiles', icon: Workflow, body: BehavioralProfiles },
  reports: { title: 'Analytics & reports', icon: ChartNoAxesCombined, body: Analytics },
  rules: { title: 'Detection rules', icon: ScrollText, body: Rules },
}
const subtitle: Record<Page, string> = {
  overview: 'Runtime security across your Kubernetes workloads.',
  threats: 'Investigate detections and review response activity.',
  matrix: 'Coverage and observed activity by MITRE ATT&CK technique.',
  profiles: 'Compare learned patterns with current workload behavior.',
  reports: 'Track detection performance and export a security report.',
  rules: 'Manage the conditions used to flag runtime events.',
}
function Brand() {
  return (
    <a className="brand" href="#/" aria-label="KubeShield AI home">
      <img src="/mark.svg" alt="" />
      <span>
        KubeShield <b>AI</b>
      </span>
    </a>
  )
}
function Login() {
  const [error, setError] = useState(''),
    [loading, set] = useState(false)
  const cache = useQueryClient()
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = e.currentTarget,
      el = form.elements.namedItem('credential') as HTMLInputElement
    const auth = el.value.trim()
    el.value = ''
    set(true)
    try {
      await mutate('/session', undefined, 'POST', { Authorization: 'Bearer ' + auth })
      await cache.invalidateQueries({ queryKey: ['session'] })
    } catch (err) {
      setError((err as Error).message)
    } finally {
      set(false)
    }
  }
  return (
    <main className="login">
      <form onSubmit={submit}>
        <Brand />
        <LockKeyhole size={26} />
        <h1>Access the console</h1>
        <p>Use a short-lived token from your approved identity provider or service account.</p>
        <label className="input-label">
          Access token
          <input name="credential" type="password" autoComplete="off" required maxLength={12000} />
        </label>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <button className="btn primary" disabled={loading}>
          {loading ? 'Verifying…' : 'Sign in'}
          <ChevronRight size={16} />
        </button>
      </form>
    </main>
  )
}
function Panel({
  page,
  session,
  theme,
  toggle,
}: {
  page: Page
  session: Session
  theme: 'light' | 'dark'
  toggle: () => void
}) {
  const cache = useQueryClient(),
    [mobile, setMobile] = useState(false),
    [collapsed, collapse] = useState(false),
    [hours, hoursTo] = useState(24),
    [namespace, namespaceTo] = useState(''),
    [detail, setDetail] = useState(''),
    [editor, edit] = useState<{ threat?: Threat } | null>(null),
    [notification, notify] = useState(''),
    [pending, act] = useState<{ action: Action; ids: string[] } | null>(null)
  const filters = { hours, namespace },
    stats = useStats(filters),
    online = useWebSocket(true),
    current = nav[page],
    Body = current.body
  useEffect(() => {
    setMobile(false)
    setDetail('')
    document.title = current.title + ' · KubeShield AI'
    window.scrollTo(0, 0)
  }, [page, current])
  async function logout() {
    try {
      await mutate('/session', undefined, 'DELETE')
      cache.clear()
      window.location.hash = '/'
    } catch (e) {
      notify((e as Error).message)
    }
  }
  const sidebar = (
    <div className="side-inner">
      <div className="brand-row">
        <Brand />
        <button
          aria-label="Close navigation"
          onClick={() => setMobile(false)}
          className="icon-btn mobile"
        >
          <X size={19} />
        </button>
      </div>
      <span className="side-label">Workspace</span>
      <nav aria-label="Console">
        {pages.map((p) => {
          const Icon = nav[p].icon
          return (
            <Tooltip key={p} title={collapsed ? nav[p].title : ''} placement="right">
              <a
                aria-current={p === page ? 'page' : undefined}
                href={'#/' + p}
                onClick={() => setMobile(false)}
              >
                <Icon size={18} />
                <span>{nav[p].title}</span>
                {p === 'threats' && !!stats.data?.active && <small>{stats.data.active}</small>}
              </a>
            </Tooltip>
          )
        })}
      </nav>
      <div className="side-foot">
        <div className="side-art" />
        <a href="#/" className="gate-back" title="Return to the gate">
          <Mountain size={18} />
          <span>Mountain gate</span>
          <ArrowUpRight size={15} />
        </a>
        <div className="identity">
          <b>{session.mode === 'demo' ? 'TR' : session.subject?.slice(-2).toUpperCase()}</b>
          <div>
            <strong>
              {session.mode === 'demo' ? 'Training console' : session.subject?.split(':').pop()}
            </strong>
            <span>
              {session.role} · {session.enforcement ? 'Policy gated' : 'Dry run'}
            </span>
          </div>
          {session.mode !== 'demo' && (
            <button className="icon-btn" onClick={logout} aria-label="Sign out">
              <LogOut size={17} />
            </button>
          )}
        </div>
      </div>
    </div>
  )
  return (
    <Context.Provider
      value={{
        session,
        stats: stats.data,
        filters,
        online,
        open: setDetail,
        notify,
        action: (action, ids) => act({ action, ids }),
        makeRule: (threat) => edit({ threat }),
      }}
    >
      <div className={'shell ' + (collapsed ? 'collapsed' : '')}>
        <aside className="side">{sidebar}</aside>
        <Drawer open={mobile} onClose={() => setMobile(false)}>
          <div className="side small">{sidebar}</div>
        </Drawer>
        <div className="workspace">
          <header className="appbar">
            <button
              onClick={() => collapse(!collapsed)}
              aria-label="Toggle sidebar"
              className="icon-btn desktop"
            >
              <PanelLeft size={18} />
            </button>
            <button
              onClick={() => setMobile(true)}
              aria-label="Open navigation"
              className="icon-btn mobile"
            >
              <Menu size={20} />
            </button>
            <span className="vline" />
            <div className="cluster-name">
              <Layers3 size={17} />
              <strong>{session.cluster}</strong>
            </div>
            {session.mode !== 'cluster' && (
              <span className="tag demo">{session.mode === 'demo' ? 'Demo data' : 'Lab'}</span>
            )}
            <div className="bar-end">
              <Live />
              <span className="vline" />
              <Tooltip title="Refresh data">
                <button
                  aria-label="Refresh data"
                  className="icon-btn refresh"
                  onClick={() => cache.invalidateQueries()}
                >
                  <RefreshCw size={17} />
                </button>
              </Tooltip>
              <Tooltip title={'Switch to ' + (theme === 'light' ? 'dark' : 'light') + ' mode'}>
                <button aria-label="Toggle theme" className="icon-btn" onClick={toggle}>
                  {theme === 'light' ? <Moon size={18} /> : <Sun size={19} />}
                </button>
              </Tooltip>
              <Tooltip title="Active alerts">
                <a href="#/threats?status=active" className="icon-btn bell" aria-label="Active alerts">
                  <Bell size={18} />
                  {!!stats.data?.active && <i />}
                </a>
              </Tooltip>
            </div>
          </header>
          <main className="content">
            <div className="title-row">
              <div>
                <h1>{current.title}</h1>
                <p>{subtitle[page]}</p>
              </div>
              <div className="controls">
                {page !== 'rules' && (
                  <Select
                    icon={<Boxes size={16} />}
                    label="Namespace"
                    value={namespace}
                    onChange={namespaceTo}
                  >
                    <option value="">All namespaces</option>
                    {stats.data?.available_namespaces.map((n) => (
                      <option value={n} key={n}>
                        {n}
                      </option>
                    ))}
                  </Select>
                )}
                {page !== 'profiles' && page !== 'rules' && (
                  <Select
                    icon={clock}
                    label="Time range"
                    value={hours}
                    onChange={(x) => hoursTo(Number(x))}
                  >
                    {ranges.map(([n, s]) => (
                      <option key={n} value={n}>
                        {s}
                      </option>
                    ))}
                  </Select>
                )}
              </div>
            </div>
            {stats.isError && (
              <Failure
                retry={stats.refetch}
                text={
                  stats.data
                    ? 'Showing the last snapshot. Refresh failed.'
                    : 'Cluster summary unavailable.'
                }
              />
            )}
            {stats.data?.partial && (
              <p className="banner">
                High event volume. Summary limited to the most recent 20,000 alerts. Narrow the time
                range.
              </p>
            )}
            {(page === 'overview' || page === 'reports') && !stats.data ? (
              stats.isLoading ? (
                <Loading />
              ) : null
            ) : (
              <Body key={page + (page === 'threats' ? JSON.stringify(filters) : '')} />
            )}
          </main>
        </div>
      </div>
      {detail && <ThreatDrawer id={detail} close={() => setDetail('')} />}
      {editor && <RuleEditor threat={editor.threat} close={() => edit(null)} />}
      {pending && <ActionDialog request={pending} close={() => act(null)} />}
      <Snackbar
        open={!!notification}
        message={notification}
        autoHideDuration={4000}
        onClose={() => notify('')}
      />
    </Context.Provider>
  )
}
function Content({ page }: { page: Page }) {
  const [theme, set] = useState<'light' | 'dark'>(() => {
      try {
        return localStorage.getItem('ks-theme') === 'dark' ? 'dark' : 'light'
      } catch {
        return 'light'
      }
    }),
    cache = useQueryClient()
  const mui = useMemo(
    () =>
      createTheme({
        palette: {
          mode: theme,
          primary: { main: theme === 'dark' ? '#b6b9fb' : '#535ab8' },
          background: { paper: theme === 'dark' ? '#20273b' : '#fff' },
        },
        shape: { borderRadius: 14 },
        typography: { fontFamily: '"Inter Variable",sans-serif' },
      }),
    [theme],
  )
  const session = useQuery({
    queryKey: ['session'],
    queryFn: () => get<Session>('/session'),
    refetchInterval: 45000,
  })
  useEffect(() => {
    const clear = () => {
      cache.removeQueries({ predicate: (q) => q.queryKey[0] !== 'session' })
      void cache.invalidateQueries({ queryKey: ['session'] })
    }
    window.addEventListener('ks-expired', clear)
    return () => window.removeEventListener('ks-expired', clear)
  }, [cache])
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      localStorage.setItem('ks-theme', theme)
    } catch {
      /* UI preference is optional in restricted browser contexts. */
    }
    return () => {
      delete document.documentElement.dataset.theme
    }
  }, [theme])
  return (
    <ThemeProvider theme={mui}>
      {session.isLoading ? (
        <div className="opening">
          <Loading />
        </div>
      ) : session.isError ? (
        <div className="opening">
          <Failure text="Cannot reach the gateway." retry={session.refetch} />
        </div>
      ) : !session.data?.authenticated ? (
        <Login />
      ) : (
        <Panel
          page={page}
          session={session.data}
          theme={theme}
          toggle={() => set(theme === 'light' ? 'dark' : 'light')}
        />
      )}
    </ThemeProvider>
  )
}
export default function Console({ page }: { page: Page }) {
  const [client] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            staleTime: 10000,
            retry: (n, e) => n < 1 && (!(e instanceof ApiError) || e.status >= 500),
          },
          mutations: { retry: 0 },
        },
      }),
  )
  return (
    <QueryClientProvider client={client}>
      <Content page={page} />
    </QueryClientProvider>
  )
}
