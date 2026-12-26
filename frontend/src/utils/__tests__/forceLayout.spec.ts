import { describe, expect, it } from 'vitest'
import { buildSimulation, lineInView, pointInView, viewBounds, type LayoutPoint } from '../forceLayout'

interface Node extends LayoutPoint {
  group: string
  level: number
}

/**
 * A graph of `size` nodes in four groups, each linked to the previous
 * node of its group.
 */
function graph(size: number): { points: Node[]; lines: { source: string; target: string }[] } {
  const points: Node[] = Array.from({ length: size }, (_, index) => ({ key: `n${index}`, radius: 5, group: `g${index % 4}`, level: index % 3 }))
  const lines = points.slice(4).map((point, index) => ({ source: point.key, target: points[index]!.key }))

  return { points, lines }
}

function settle(mode: 'force' | 'grouped' | 'radial', size = 120): Node[] {
  const { points, lines } = graph(size)

  buildSimulation(points, lines, mode, (point) => point.level, (point) => point.group).stop().tick(300)

  return points
}

const rounded = (points: Node[]) => points.map((point) => [Math.round(point.x ?? 0), Math.round(point.y ?? 0)])

describe('force layouts', () => {
  it('settle the same graph the same way every time', () => {
    for (const mode of ['force', 'grouped', 'radial'] as const) {
      expect(rounded(settle(mode))).toEqual(rounded(settle(mode)))
    }
  })

  it('keep groups apart in the grouped layout', () => {
    const points = settle('grouped')
    const centre = (group: string) => {
      const members = points.filter((point) => point.group === group)

      return { x: members.reduce((sum, point) => sum + (point.x ?? 0), 0) / members.length, y: members.reduce((sum, point) => sum + (point.y ?? 0), 0) / members.length }
    }

    const a = centre('g0')
    const c = centre('g2')

    expect(Math.hypot(a.x - c.x, a.y - c.y)).toBeGreaterThan(60)
  })

  it('put higher levels on wider rings in the radial layout', () => {
    const points = settle('radial')
    const ring = (level: number) => {
      const members = points.filter((point) => point.level === level)

      return members.reduce((sum, point) => sum + Math.hypot(point.x ?? 0, point.y ?? 0), 0) / members.length
    }

    expect(ring(2)).toBeGreaterThan(ring(1))
    expect(ring(1)).toBeGreaterThan(ring(0))
  })

  it('settle a thousand nodes within a test budget', () => {
    const started = performance.now()

    settle('force', 1000)

    expect(performance.now() - started).toBeLessThan(8000)
  }, 12_000)
})

describe('drawing only what the camera shows', () => {
  const bounds = viewBounds({ x: 0, y: 0, k: 2 }, 400, 300, 0)

  it('maps the screen to world bounds through the zoom', () => {
    expect(bounds).toEqual({ left: -0, top: -0, right: 200, bottom: 150 })
  })

  it('keeps points that touch the view and drops the rest', () => {
    expect(pointInView(100, 100, 5, bounds)).toBe(true)
    expect(pointInView(-4, 10, 5, bounds)).toBe(true)
    expect(pointInView(-40, 10, 5, bounds)).toBe(false)
  })

  it('never drops a line that may cross the view', () => {
    expect(lineInView(-50, 50, 250, 50, bounds)).toBe(true)
    expect(lineInView(-50, 10, -10, 90, bounds)).toBe(false)
    expect(lineInView(250, -20, 300, -40, bounds)).toBe(false)
  })
})
