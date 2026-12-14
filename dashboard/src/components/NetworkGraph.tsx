import { useEffect, useRef } from 'react'
import {
  forceCenter,
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  drag,
  select,
  type SimulationNodeDatum,
  type SimulationLinkDatum,
} from 'd3'
import { Empty } from './UI'
interface Node extends SimulationNodeDatum {
  id: string
  origin: boolean
  newEdge: boolean
}
export type Edge = { from: string; to: string; unexpected?: boolean }
export default function NetworkGraph({ flows }: { flows: Edge[] }) {
  const ref = useRef<SVGSVGElement>(null)
  const encoded = JSON.stringify(flows.slice(0, 48))
  useEffect(() => {
    if (!ref.current) return
    const svg = select(ref.current)
    svg.selectAll('*').remove()
    const edges = JSON.parse(encoded) as Edge[]
    const ids = [...new Set(edges.flatMap((e) => [e.from, e.to]))],
      nodes: Node[] = ids.map((id) => ({
        id,
        origin: edges.some((e) => e.from === id),
        newEdge: edges.some((e) => e.to === id && e.unexpected),
      }))
    const links: SimulationLinkDatum<Node>[] = edges.map((e) => ({ source: e.from, target: e.to }))
    const sim = forceSimulation(nodes)
      .force(
        'link',
        forceLink<Node, SimulationLinkDatum<Node>>(links)
          .id((d) => d.id)
          .distance(108),
      )
      .force('charge', forceManyBody().strength(-590))
      .force('collision', forceCollide(43))
      .force('center', forceCenter(270, 108))
    const line = svg
      .append('g')
      .selectAll('line')
      .data(links)
      .join('line')
      .attr('stroke', (_, i) => (edges[i].unexpected ? 'var(--red)' : 'var(--purple)'))
      .attr('stroke-dasharray', (_, i) => (edges[i].unexpected ? '4,4' : 'none'))
      .attr('opacity', 0.6)
      .attr('stroke-width', 2)
    const group = svg
      .append('g')
      .selectAll<SVGGElement, Node>('g')
      .data(nodes)
      .join('g')
      .style('cursor', 'grab')
    group
      .append('circle')
      .attr('r', (d) => (d.origin ? 19 : 13))
      .attr('fill', (d) => (d.newEdge ? 'var(--red)' : d.origin ? 'var(--purple)' : 'var(--green)'))
      .attr('stroke-width', 7)
      .attr('stroke', 'var(--paper)')
    group.append('circle').attr('r', 4).attr('fill', 'white')
    group.append('title').text((d) => d.id)
    group
      .append('text')
      .text((d) => (d.id.length > 26 ? '…' + d.id.slice(-25) : d.id))
      .attr('text-anchor', 'middle')
      .attr('y', 34)
      .attr('font-size', 12)
      .attr('font-weight', '550')
      .attr('fill', 'var(--ink)')
      .attr('stroke', 'var(--paper)')
      .attr('stroke-width', 4)
      .attr('paint-order', 'stroke')
    group.call(
      drag<SVGGElement, Node>()
        .on('start', (ev, d) => {
          if (!ev.active) sim.alphaTarget(0.25).restart()
          d.fx = d.x
          d.fy = d.y
        })
        .on('drag', (ev, d) => {
          d.fx = ev.x
          d.fy = ev.y
        })
        .on('end', (ev, d) => {
          if (!ev.active) sim.alphaTarget(0)
          d.fx = null
          d.fy = null
        }),
    )
    function draw() {
      nodes.forEach((d) => {
        d.x = Math.max(82, Math.min(458, d.x || 270))
        d.y = Math.max(30, Math.min(185, d.y || 110))
      })
      line
        .attr('x1', (d) => (d.source as Node).x!)
        .attr('y1', (d) => (d.source as Node).y!)
        .attr('x2', (d) => (d.target as Node).x!)
        .attr('y2', (d) => (d.target as Node).y!)
      group.attr('transform', (d) => `translate(${d.x},${d.y})`)
    }
    sim.on('tick', draw)
    sim.tick(70)
    draw()
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) sim.stop()
    return () => {
      sim.stop()
    }
  }, [encoded])
  return flows.length ? (
    <svg
      ref={ref}
      role="img"
      aria-label="Communication graph. Nodes can be dragged."
      viewBox="0 0 540 230"
      className="network-graph"
    />
  ) : (
    <Empty>No network edges observed.</Empty>
  )
}
