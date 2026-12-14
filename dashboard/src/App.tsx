import { useState, useLayoutEffect, lazy, Suspense, Component, type ReactNode } from 'react'
import Dive from './components/Dive'
import { pages, type Page } from './types'

const Console = lazy(() => import('./Console'))
function route() {
  return location.hash.replace(/^#\/?/, '').split('?')[0]
}
class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  render() {
    return this.state.failed ? (
      <div className="opening">
        This view couldn’t be displayed. <a href="/">Return to the gate</a>
      </div>
    ) : (
      this.props.children
    )
  }
}
export default function App() {
  const [page, setPage] = useState(route)
  useLayoutEffect(() => {
    function navigate() {
      setPage(route())
      window.scrollTo(0, 0)
    }
    window.addEventListener('hashchange', navigate)
    return () => window.removeEventListener('hashchange', navigate)
  }, [])
  return (
    <Boundary>
      {pages.includes(page as Page) ? (
        <Suspense
          fallback={
            <div className="opening" role="status">
              Opening console…
            </div>
          }
        >
          <Console page={page as Page} />
        </Suspense>
      ) : (
        <Dive />
      )}
    </Boundary>
  )
}
