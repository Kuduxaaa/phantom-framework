import { describe, expect, it } from 'vitest'
import { CLOSEST, FARTHEST, HOME, pan, zoom } from '../camera'

const box = { width: 1000, height: 600 }

describe('camera', () => {
  it('keeps the point under the pointer in place while zooming', () => {
    const at = { x: 300, y: 200 }
    const near = zoom(HOME, 2, at, box)

    expect(near.k).toBe(2)
    expect((at.x - near.x) / near.k).toBeCloseTo(300)
    expect((at.y - near.y) / near.k).toBeCloseTo(200)
  })

  it('stops at the closest and the farthest', () => {
    expect(zoom(HOME, 100, { x: 0, y: 0 }, box).k).toBe(CLOSEST)
    expect(zoom(HOME, 0.001, { x: 0, y: 0 }, box).k).toBe(FARTHEST)
  })

  it('never loses the canvas out of sight', () => {
    expect(pan(HOME, 1e6, 1e6, box)).toEqual({ k: 1, x: 910, y: 510 })
    expect(pan(HOME, -1e6, -1e6, box)).toEqual({ k: 1, x: -910, y: -510 })
  })
})
