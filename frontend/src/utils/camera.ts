/**
 * Where a canvas is looked at from: moved by `x`, `y` screen pixels and
 * `k` times its fitted size. At `HOME` all of it is in view.
 */

export interface Camera {
  x: number
  y: number
  k: number
}

export interface Box {
  width:  number
  height: number
}

export const HOME: Camera = { x: 0, y: 0, k: 1 }

export const CLOSEST = 4

export const FARTHEST = 0.4

const KEPT = 90

const between = (value: number, least: number, most: number): number => Math.min(most, Math.max(least, value))

/**
 * Move, but never so far that the canvas is lost out of sight.
 */
export function pan(camera: Camera, x: number, y: number, box: Box): Camera {
  return {
    k: camera.k,
    x: between(camera.x + x, KEPT - box.width * camera.k, box.width - KEPT),
    y: between(camera.y + y, KEPT - box.height * camera.k, box.height - KEPT),
  }
}

/**
 * Zoom by a factor and keep what is under the point where it is.
 */
export function zoom(camera: Camera, factor: number, at: { x: number; y: number }, box: Box): Camera {
  const k = between(camera.k * factor, FARTHEST, CLOSEST)
  const ratio = k / camera.k

  return pan({ k, x: at.x - (at.x - camera.x) * ratio, y: at.y - (at.y - camera.y) * ratio }, 0, 0, box)
}
