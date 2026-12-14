import { useLayoutEffect, useRef, type CSSProperties } from 'react'
import Lenis from 'lenis'
import { pages } from '../types'

const clamp = (x: number) => Math.max(0, Math.min(x, 1))
// One tangent shared by both segments. No dwell or discontinuity at the lake.
export function keyframe(u: number, a: number, b: number, c: number) {
  const k = 0.42,
    d0 = (b - a) / k,
    d1 = (c - b) / (1 - k),
    m = d0 * d1 > 0 ? 1 / (k / d0 + (1 - k) / d1) : 0
  const first = u <= k,
    h = first ? k : 1 - k,
    t = first ? u / h : (u - k) / h,
    t2 = t * t,
    t3 = t * t2
  return (
    (2 * t3 - 3 * t2 + 1) * (first ? a : b) +
    (-2 * t3 + 3 * t2) * (first ? b : c) +
    (first ? t3 - t2 : t3 - 2 * t2 + t) * h * m
  )
}
interface Track {
  el: HTMLImageElement
  b: number
  c: number
  dx?: number
  fade?: number
  speed?: number
  band?: number
}
function mask(el: HTMLElement, value: string) {
  el.style.maskImage = value
  el.style.webkitMaskImage = value
}
function translate(el: HTMLElement, y: number, dx = 0, s = 1) {
  el.style.transform = `translate3d(${dx}%,${y * 100}%,0) scale(${s})`
}

function stage(dive: HTMLElement, frame: HTMLDivElement) {
  const root = document.documentElement,
    reduce = matchMedia('(prefers-reduced-motion: reduce)')
  root.classList.add('lobby')
  const layers: Track[] = [],
    images: HTMLImageElement[] = []
  function img(key: string, parent: HTMLElement = frame) {
    const el = document.createElement('img')
    el.className = 'layer'
    el.alt = ''
    el.draggable = false
    el.decoding = 'async'
    el.dataset.layer = key
    el.src = `/scenery/${key}.webp`
    images.push(el)
    parent.appendChild(el)
    return el
  }
  function add(key: string, b: number, c: number, opts: Partial<Omit<Track, 'el' | 'b' | 'c'>> = {}) {
    const el = img(key)
    layers.push({ el, b, c, ...opts })
    return el
  }
  function trees(key: string, b: number, c: number, dx: number, fade: number) {
    add(key, b, c, { dx: -dx, fade }).style.clipPath = 'inset(0 50% 0 0)'
    add(key, b, c, { dx, fade }).style.clipPath = 'inset(0 0 0 50%)'
  }
  add('sky', 0, -0.12)
  add('side', -0.15, -0.6, { fade: 10 })
  add('stairs', -0.1, -0.6)
  add('hall', -0.1, -0.6)
  add('stairs', -0.15, -0.63, { band: 66, fade: 5, speed: 40 })
  mask(
    add('people', -0.15, -0.63),
    'linear-gradient(to bottom,transparent 66.8%,#000 66.8%,#000 68%,transparent 68%)',
  )
  add('stairs', -0.2, -0.66, { band: 72, fade: 7, speed: 30 })
  mask(add('people', -0.2, -0.66), 'linear-gradient(to bottom, transparent 67.5%,#000 68%)')
  trees('larch', -0.2, -0.8, 7, 30)
  add('pav', -0.2, -0.85, { fade: 14 })
  trees('mid', -0.27, -0.95, 5, 18)
  trees('near', -0.36, -1.2, 6, 34)
  const cave = document.createElement('div'),
    inside = document.createElement('div')
  cave.className = 'cave'
  inside.className = 'cave-in'
  frame.appendChild(cave)
  cave.appendChild(inside)
  img('lake', inside)
  img('walls', cave)
  const arch = img('arch'),
    flags = img('flags')
  arch.style.transformOrigin = '50% 100%'
  mask(flags, 'linear-gradient(to bottom,transparent 1%,#000 13%)')
  let last = -1,
    spare = 0,
    track = 1,
    top = 0,
    raf = 0,
    alive = true,
    lenis: Lenis | undefined
  function render(p: number, force = false) {
    if (!force && Math.abs(p - last) < 0.00001) return
    last = p
    const u = clamp((p - 0.03) / 0.94),
      K = (a: number, b: number, c: number) => keyframe(u, a, b, c)
    frame.style.transform = `translate3d(-50%,${spare * 0.6 * K(0, 1, 1)}px,0)`
    for (const { el, b, c, dx, fade, speed = 6, band } of layers) {
      const y = K(0, b, c)
      translate(el, y, dx)
      if (fade) {
        const f = fade * clamp(-y * speed),
          // Do not let the moving feather cut the three figures painted on
          // the hall. Their feet extend to 65.2% in the hall layer.
          topEdge = band ? Math.max(band, 65.6 + 100 * (K(0, -0.1, -0.6) - y)) : 0,
          start = band ? `transparent ${topEdge}%, #000 ${topEdge + 1.2}%, ` : ''
        mask(
          el,
          f || band
            ? `linear-gradient(to bottom,${start}#000 ${100 - f}%${f ? ',transparent 100%' : ''})`
            : 'none',
        )
      }
    }
    const ay = K(1, 0.16, -0.07),
      scale = K(1, 1, 1.75),
      fb = 26 * clamp((u - 0.42) / 0.58 / 0.35)
    translate(arch, ay, 0, scale)
    mask(arch, fb ? `linear-gradient(to bottom,#000 ${100 - fb}%,transparent 100%)` : 'none')
    translate(inside, K(0.22, 0.2, 0), 0, K(0.8, 0.8, 1))
    const seal = (1 - 0.4 * scale + ay) * 100,
      edge = seal - 11 * scale
    cave.style.visibility = edge >= 100 ? 'hidden' : 'visible'
    mask(cave, `linear-gradient(to bottom,transparent ${edge}%,#000 ${seal}%)`)
    translate(flags, K(0.14, 0.14, 0))
    flags.style.opacity = String(clamp((u - 0.55) / 0.35))
  }
  function progress() {
    return reduce.matches ? 0.42 : clamp(((lenis?.scroll ?? window.scrollY) - top) / track)
  }
  function measure() {
    spare = Math.min(0, innerHeight - frame.getBoundingClientRect().height)
    track = Math.max(1, dive.offsetHeight - innerHeight)
    top = dive.offsetTop
    render(progress(), true)
  }
  function animate(now: number) {
    lenis?.raf(now)
    render(progress())
    raf = requestAnimationFrame(animate)
  }
  function motion() {
    cancelAnimationFrame(raf)
    lenis?.destroy()
    lenis = undefined
    measure()
    if (!reduce.matches) {
      lenis = new Lenis({ lerp: 0.085, wheelMultiplier: 0.9, smoothWheel: true })
      raf = requestAnimationFrame(animate)
    }
  }
  render(reduce.matches ? 0.42 : 0, true)
  motion()
  window.addEventListener('resize', measure)
  reduce.addEventListener('change', motion)
  const ready = () => {
      if (alive) root.classList.add('ready')
    },
    safety = window.setTimeout(ready, 5000)
  void Promise.allSettled(images.map((el) => el.decode())).then(() => {
    clearTimeout(safety)
    ready()
  })
  return () => {
    alive = false
    clearTimeout(safety)
    cancelAnimationFrame(raf)
    lenis?.destroy()
    window.removeEventListener('resize', measure)
    reduce.removeEventListener('change', motion)
    frame.replaceChildren()
    root.classList.remove('ready', 'lobby')
  }
}
function Link({ name, index }: { name: string; index: number }) {
  return (
    <a href={'#/' + name} style={{ '--i': index } as CSSProperties}>
      {name}
    </a>
  )
}
export default function Dive() {
  const dive = useRef<HTMLElement>(null),
    frame = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    document.title = 'KubeShield AI'
    return stage(dive.current!, frame.current!)
  }, [])
  return (
    <main ref={dive} id="dive" className="dive">
      <div className="stage">
        <div id="card" className="card">
          <div ref={frame} id="frame" className="frame" aria-hidden="true" />
          <nav className="nav" aria-label="Main">
            {pages.slice(0, 3).map((p, i) => (
              <Link key={p} name={p} index={i} />
            ))}
            <a
              className="gate-logo"
              href="#/"
              aria-label="KubeShield AI home"
              onClick={(e) => {
                e.preventDefault()
                window.scrollTo(0, 0)
              }}
              style={{ '--i': 3 } as CSSProperties}
            >
              <svg
                viewBox="0 0 48 22"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M1 21 L15 4 L24 14 L31 7 L47 21" />
                <path d="M10 21 L15 15 L19 21" />
                <path d="M27 21 L31 16 L36 21" />
              </svg>
            </a>
            {pages.slice(3).map((p, i) => (
              <Link key={p} name={p} index={4 + i} />
            ))}
          </nav>
        </div>
      </div>
    </main>
  )
}
