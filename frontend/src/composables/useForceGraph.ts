/**
 * Draws a node-link graph on a canvas with a force layout (d3-force),
 * shared by the notes graph and the asset graph.
 *
 * Drag the background to pan, the wheel to zoom around the pointer, drag
 * a node to move it. Hovering a node lights it and its neighbours and
 * dims the rest; a click opens it (Shift+click is passed on for the
 * caller to use). Labels are always drawn for the hovered neighbourhood,
 * matching and active nodes, for nodes the caller names from a moderate
 * zoom, and for everything when close. With reduced motion the layout
 * is computed at once and drawn still. Colours are theme tokens the
 * caller picks per node, re-read when the theme changes.
 *
 * Layouts: `force` (the default), `radial` (rings by `levelOf`, e.g.
 * distance from a focused node) and `grouped` (nodes pulled towards a
 * centre per `groupOf`, e.g. their registrable domain). Changing the
 * layout re-runs the simulation from the current positions. Only what
 * the camera shows is drawn (`utils/forceLayout.ts`), so large graphs
 * stay fluid; the simulation itself lives there too and is tested for
 * reproducible layouts.
 */

export type ForceLayout = 'force' | 'radial' | 'grouped'

import type { Simulation } from 'd3-force'
import { onBeforeUnmount, onMounted, ref, shallowRef, watch, type Ref } from 'vue'
import { useTheme } from '@/composables/useTheme'
import { buildSimulation, lineInView, pointInView, viewBounds, type LayoutLine } from '@/utils/forceLayout'

export { groupCentres } from '@/utils/forceLayout'

export interface ForcePoint {
  key:     string
  label:   string
  radius:  number
  match:   boolean
  exists?: boolean
  x?:      number
  y?:      number
  vx?:     number
  vy?:     number
  fx?:     number | null
  fy?:     number | null
}

export interface ForceLine<P extends ForcePoint> {
  source: string | P
  target: string | P
}

export interface ForceView<P extends ForcePoint> {
  points:     P[]
  lines:      ForceLine<P>[]
  neighbours: Map<string, Set<string>>
}

interface Options<P extends ForcePoint> {
  canvas:     Ref<HTMLCanvasElement | null>
  view:       Ref<ForceView<P> | null>
  active:     Ref<string | null>
  open:       (point: P, shift: boolean) => void
  colourOf:   (point: P) => string
  earlyLabel: (point: P) => boolean
  layout?:    Ref<ForceLayout>
  levelOf?:   (point: P) => number
  groupOf?:   (point: P) => string | null
}

export function endKey<P extends ForcePoint>(end: string | P): string {
  return typeof end === 'string' ? end : end.key
}

export function useForceGraph<P extends ForcePoint>({ canvas, view, active, open, colourOf, earlyLabel, layout, levelOf, groupOf }: Options<P>) {
  const hovered = shallowRef<P | null>(null)
  const zoom = ref<number>(1)

  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  const colours = new Map<string, string>()
  const camera = { x: 0, y: 0, k: 1 }

  let simulation: Simulation<P, ForceLine<P>> | null = null
  let size = { width: 0, height: 0 }
  let frame = 0
  let drag: { point: P | null; x: number; y: number; moved: boolean; shift: boolean } | null = null

  function token(name: string): string {
    if (!colours.has(name) && canvas.value) {
      colours.set(name, getComputedStyle(canvas.value).getPropertyValue(name).trim() || 'gray')
    }

    return colours.get(name) ?? 'gray'
  }

  function world(event: PointerEvent | WheelEvent): { x: number; y: number } {
    const box = canvas.value!.getBoundingClientRect()

    return { x: (event.clientX - box.left - camera.x) / camera.k, y: (event.clientY - box.top - camera.y) / camera.k }
  }

  function hit(event: PointerEvent): P | null {
    const at = world(event)
    let best: P | null = null
    let distance = Infinity

    for (const point of view.value?.points ?? []) {
      const d = Math.hypot((point.x ?? 0) - at.x, (point.y ?? 0) - at.y)

      if (d < point.radius + 4 / camera.k && d < distance) {
        best = point
        distance = d
      }
    }

    return best
  }

  function focusSet(): Set<string> | null {
    const point = hovered.value

    return point ? new Set([point.key, ...(view.value?.neighbours.get(point.key) ?? [])]) : null
  }

  /**
   * Paint one frame: edges, then nodes, then labels in screen space so
   * text stays crisp at any zoom.
   */
  function draw(): void {
    frame = 0

    const element = canvas.value
    const current = view.value
    const context = element?.getContext('2d')

    if (!element || !current || !context) {
      return
    }

    const ratio = window.devicePixelRatio || 1
    const focus = focusSet()

    context.setTransform(ratio, 0, 0, ratio, 0, 0)
    context.clearRect(0, 0, size.width, size.height)
    context.setTransform(ratio * camera.k, 0, 0, ratio * camera.k, ratio * camera.x, ratio * camera.y)
    context.lineWidth = 1 / camera.k

    const bounds = viewBounds(camera, size.width, size.height)
    const anyMatch = current.points.some((item) => item.match)

    for (const line of current.lines) {
      const source = line.source as P
      const target = line.target as P

      if (!lineInView(source.x ?? 0, source.y ?? 0, target.x ?? 0, target.y ?? 0, bounds)) {
        continue
      }
      const lit = focus?.has(endKey(source)) && focus.has(endKey(target)) && (endKey(source) === hovered.value?.key || endKey(target) === hovered.value?.key)

      context.strokeStyle = token(lit ? '--graph-edge-lit' : focus ? '--graph-edge-dim' : '--graph-edge')
      context.beginPath()
      context.moveTo(source.x ?? 0, source.y ?? 0)
      context.lineTo(target.x ?? 0, target.y ?? 0)
      context.stroke()
    }

    for (const point of current.points) {
      if (!pointInView(point.x ?? 0, point.y ?? 0, point.radius, bounds)) {
        continue
      }

      const dim = focus ? !focus.has(point.key) : anyMatch && !point.match

      context.globalAlpha = dim ? 0.16 : point.exists === false ? 0.45 : 1
      context.fillStyle = token(colourOf(point))
      context.beginPath()
      context.arc(point.x ?? 0, point.y ?? 0, point.radius, 0, Math.PI * 2)
      context.fill()

      if (point.key === active.value || point.match) {
        context.globalAlpha = 1
        context.strokeStyle = token(point.match ? '--accent' : '--fg')
        context.lineWidth = 1.5 / camera.k
        context.beginPath()
        context.arc(point.x ?? 0, point.y ?? 0, point.radius + 3 / camera.k, 0, Math.PI * 2)
        context.stroke()
        context.lineWidth = 1 / camera.k
      }
    }

    context.globalAlpha = 1
    context.setTransform(ratio, 0, 0, ratio, 0, 0)
    context.font = '500 11.5px Geist, system-ui, sans-serif'
    context.textAlign = 'center'

    for (const point of current.points) {
      const forced = focus?.has(point.key) || point.match || point.key === active.value
      const visible = forced || (!focus && (camera.k > 1.7 || (earlyLabel(point) && camera.k > 0.9)))

      if (!visible || !pointInView(point.x ?? 0, point.y ?? 0, point.radius, bounds)) {
        continue
      }

      const label = point.label.length > 42 ? `${point.label.slice(0, 41)}…` : point.label

      context.fillStyle = token(forced ? '--fg' : '--fg-muted')
      context.fillText(label, camera.x + (point.x ?? 0) * camera.k, camera.y + ((point.y ?? 0) + point.radius) * camera.k + 14)
    }
  }

  function schedule(): void {
    frame ||= requestAnimationFrame(draw)
  }

  /**
   * Frame the whole graph in the canvas with a small margin.
   */
  function fit(): void {
    const points = view.value?.points ?? []

    if (!points.length || !size.width) {
      return
    }

    const xs = points.map((point) => point.x ?? 0)
    const ys = points.map((point) => point.y ?? 0)
    const width = Math.max(...xs) - Math.min(...xs) + 80
    const height = Math.max(...ys) - Math.min(...ys) + 80

    camera.k = Math.min(1.5, Math.max(0.2, Math.min(size.width / width, size.height / height)))
    camera.x = size.width / 2 - ((Math.max(...xs) + Math.min(...xs)) / 2) * camera.k
    camera.y = size.height / 2 - ((Math.max(...ys) + Math.min(...ys)) / 2) * camera.k
    zoom.value = camera.k
    schedule()
  }

  function zoomBy(factor: number, origin = { x: size.width / 2, y: size.height / 2 }): void {
    const next = Math.min(4, Math.max(0.15, camera.k * factor))

    camera.x = origin.x - ((origin.x - camera.x) * next) / camera.k
    camera.y = origin.y - ((origin.y - camera.y) * next) / camera.k
    camera.k = next
    zoom.value = next
    schedule()
  }

  function start(current: ForceView<P> | null): void {
    const previous = new Map((simulation?.nodes() ?? []).map((point) => [point.key, point]))
    const first = !simulation

    simulation?.stop()

    if (!current) {
      return
    }

    for (const point of current.points) {
      const before = previous.get(point.key)

      if (before) {
        point.x = before.x
        point.y = before.y
      }
    }

    simulation = buildSimulation<P & { index?: number }>(current.points, current.lines as LayoutLine<P>[], layout?.value ?? 'force', levelOf, groupOf)
      .on('tick', schedule) as unknown as Simulation<P, ForceLine<P>>

    if (!first) {
      simulation.alpha(0.35)
    }

    if (reduced) {
      simulation.stop().tick(first ? 300 : 120)
      schedule()
    }

    if (first) {
      setTimeout(fit, reduced ? 0 : 650)
    }
  }

  function onDown(event: PointerEvent): void {
    const point = hit(event)

    drag = { point, x: event.clientX, y: event.clientY, moved: false, shift: event.shiftKey }
    canvas.value?.setPointerCapture(event.pointerId)

    if (point && simulation && !reduced) {
      simulation.alphaTarget(0.25).restart()
    }
  }

  function onMove(event: PointerEvent): void {
    if (!drag) {
      const point = hit(event)

      if (point !== hovered.value) {
        hovered.value = point
        schedule()
      }

      return
    }

    drag.moved ||= Math.hypot(event.clientX - drag.x, event.clientY - drag.y) > 3

    if (drag.point) {
      const at = world(event)

      drag.point.fx = at.x
      drag.point.fy = at.y

      if (reduced) {
        drag.point.x = at.x
        drag.point.y = at.y
      }
    } else {
      camera.x += event.movementX
      camera.y += event.movementY
    }

    schedule()
  }

  function onUp(): void {
    if (drag?.point) {
      if (!drag.moved) {
        open(drag.point, drag.shift)
      }

      drag.point.fx = null
      drag.point.fy = null
      simulation?.alphaTarget(0)
    }

    drag = null
  }

  function onWheel(event: WheelEvent): void {
    const box = canvas.value!.getBoundingClientRect()

    zoomBy(Math.exp(-event.deltaY * 0.0015), { x: event.clientX - box.left, y: event.clientY - box.top })
  }

  const observer = new ResizeObserver(([entry]) => {
    const element = canvas.value
    const ratio = window.devicePixelRatio || 1

    if (!element || !entry) {
      return
    }

    size = { width: entry.contentRect.width, height: entry.contentRect.height }
    element.width = Math.round(size.width * ratio)
    element.height = Math.round(size.height * ratio)
    schedule()
  })

  onMounted(() => canvas.value && observer.observe(canvas.value))

  onBeforeUnmount(() => {
    observer.disconnect()
    simulation?.stop()
    cancelAnimationFrame(frame)
  })

  watch(view, start, { immediate: true })

  if (layout) {
    watch(layout, () => {
      start(view.value)
      simulation?.alpha(0.9)
      setTimeout(fit, reduced ? 0 : 700)
    })
  }
  watch(active, schedule)
  watch(useTheme().resolved, () => (colours.clear(), schedule()))

  return { hovered, zoom, fit, zoomBy, onDown, onMove, onUp, onWheel, leave: () => ((hovered.value = null), schedule()) }
}
