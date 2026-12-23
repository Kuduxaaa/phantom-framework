/**
 * Pure helpers behind the proxy timeline: the time extent of the history,
 * bucketing into bars, zooming the window, axis ticks, latency points and
 * the summary figures and host table for a range.
 */

import type { ProxyEntry } from '@/types'
import { formatBytes } from '@/utils/format'

export interface TimelineRange {
  start: number
  end:   number
}

export interface TimelineBucket {
  start:   number
  end:     number
  ok:      number
  errors:  number
  latency: number
}

export interface TimelineStat {
  label: string
  value: string
  tone?: 'err'
}

export interface TimelineHost {
  host:    string
  count:   number
  errors:  number
  latency: number
  share:   number
}

export interface TimelineTick {
  px:   number
  text: string
}

export interface LatencyPoint {
  x:     number
  y:     number
  index: number
}

export interface PlotBox {
  top:    number
  height: number
}

export const TIMELINE_BUCKETS = 80
export const TIMELINE_MIN_SPAN = 2000
export const TIMELINE_HOST_LIMIT = 12

/**
 * Whether an exchange counts as an error: a 5xx or a failed request. A
 * 4xx is an ordinary answer while testing.
 */
export function isTimelineError(entry: ProxyEntry): boolean {
  return entry.status >= 500 || Boolean(entry.error)
}

/**
 * Whether an exchange's time says something about the server. One held by
 * Intercept waited for the user, not for the server.
 */
function isTimed(entry: ProxyEntry): boolean {
  return entry.dur > 0 && !entry.intercepted
}

/**
 * Wall-clock label for a point in time, with seconds on request.
 */
export function clockLabel(time: number, withSeconds = false): string {
  return new Date(time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: withSeconds ? '2-digit' : undefined })
}

/**
 * Time span covered by the entries, widened to at least `TIMELINE_MIN_SPAN`
 * around them. An empty list yields the unit range.
 */
export function timelineExtent(entries: ProxyEntry[]): TimelineRange {
  let start = Infinity
  let end = -Infinity

  for (const entry of entries) {
    start = Math.min(start, entry.ts)
    end = Math.max(end, entry.ts)
  }

  if (!Number.isFinite(start)) {
    return { start: 0, end: 1 }
  }

  return end - start < TIMELINE_MIN_SPAN ? { start: start - TIMELINE_MIN_SPAN / 2, end: end + TIMELINE_MIN_SPAN / 2 } : { start, end }
}

/**
 * Count successes and errors and average the latency per equal slice of
 * the range. Entries outside the range are left out.
 */
export function bucketize(entries: ProxyEntry[], range: TimelineRange, count = TIMELINE_BUCKETS): TimelineBucket[] {
  const { start, end } = range
  const step = (end - start) / count
  const sums = Array.from({ length: count }, () => ({ ok: 0, errors: 0, latency: 0, timed: 0 }))

  for (const entry of entries) {
    if (entry.ts < start || entry.ts > end) {
      continue
    }

    const slot = sums[Math.min(count - 1, Math.floor((entry.ts - start) / step))]!

    if (isTimelineError(entry)) slot.errors += 1
    else slot.ok += 1

    if (isTimed(entry)) {
      slot.latency += entry.dur
      slot.timed += 1
    }
  }

  return sums.map((slot, index) => ({
    start:   start + index * step,
    end:     start + (index + 1) * step,
    ok:      slot.ok,
    errors:  slot.errors,
    latency: slot.timed ? Math.round(slot.latency / slot.timed) : 0,
  }))
}

/**
 * Zoom the window around `pivot` by one wheel step. The window never grows
 * past the extent nor shrinks below `TIMELINE_MIN_SPAN`; reaching the full
 * extent returns `null` (no zoom).
 */
export function zoomWindow(current: TimelineRange, extent: TimelineRange, pivot: number, zoomOut: boolean): TimelineRange | null {
  const { start, end } = current
  const factor = zoomOut ? 1.25 : 0.8
  const span = Math.min(extent.end - extent.start, Math.max(TIMELINE_MIN_SPAN, (end - start) * factor))
  const ratio = (pivot - start) / (end - start)

  let nextStart = pivot - span * ratio

  nextStart = Math.max(extent.start, Math.min(nextStart, extent.end - span))

  return span >= extent.end - extent.start ? null : { start: nextStart, end: nextStart + span }
}

/**
 * Evenly spaced axis labels, about one per 140 px, with seconds when the
 * window is under ten minutes.
 */
export function timelineTicks(range: TimelineRange, width: number): TimelineTick[] {
  const { start, end } = range
  const count = Math.max(2, Math.floor(width / 140))
  const seconds = end - start < 10 * 60_000

  return Array.from({ length: count + 1 }, (_, index) => {
    const time = start + ((end - start) * index) / count

    return { px: ((time - start) / (end - start)) * width, text: clockLabel(time, seconds) }
  })
}

/**
 * Average latency per bucket as points on a square-root scale, so one
 * long-polling request does not flatten every other bucket to the floor.
 */
export function latencyPoints(buckets: TimelineBucket[], barWidth: number, plot: PlotBox): LatencyPoint[] {
  const peak = Math.max(1, ...buckets.map((bucket) => bucket.latency))

  return buckets
    .map((bucket, index) => ({ bucket, index }))
    .filter(({ bucket }) => bucket.latency > 0)
    .map(({ bucket, index }) => ({
      index,
      x: (index + 0.5) * barWidth,
      y: plot.top + plot.height - Math.sqrt(bucket.latency / peak) * plot.height * 0.92,
    }))
}

/**
 * Summary figures for a set of exchanges: count, errors, median and p95
 * latency, and bytes received.
 */
export function timelineStats(entries: ProxyEntry[]): TimelineStat[] {
  const timed = entries.filter(isTimed).map((entry) => entry.dur).sort((a, b) => a - b)
  const p95 = timed.length ? timed[Math.min(timed.length - 1, Math.floor(timed.length * 0.95))] : 0

  return [
    { label: 'Requests', value: entries.length.toLocaleString() },
    { label: 'Errors', value: entries.filter(isTimelineError).length.toLocaleString(), tone: 'err' },
    { label: 'Median latency', value: timed.length ? `${timed[Math.floor(timed.length / 2)]} ms` : '—' },
    { label: 'p95 latency', value: timed.length ? `${p95} ms` : '—' },
    { label: 'Received', value: formatBytes(entries.reduce((sum, entry) => sum + entry.size, 0)) },
  ]
}

/**
 * Busiest hosts first, with errors, average latency and the share of the
 * busiest host's count.
 */
export function timelineHosts(entries: ProxyEntry[], limit = TIMELINE_HOST_LIMIT): TimelineHost[] {
  const table = new Map<string, { count: number; errors: number; latency: number; timed: number }>()

  for (const entry of entries) {
    const row = table.get(entry.host) ?? { count: 0, errors: 0, latency: 0, timed: 0 }

    row.count += 1
    row.errors += isTimelineError(entry) ? 1 : 0

    if (isTimed(entry)) {
      row.latency += entry.dur
      row.timed += 1
    }

    table.set(entry.host, row)
  }

  const max = Math.max(1, ...[...table.values()].map((row) => row.count))

  return [...table.entries()]
    .map(([host, row]) => ({
      host,
      count:   row.count,
      errors:  row.errors,
      latency: row.timed ? Math.round(row.latency / row.timed) : 0,
      share:   row.count / max,
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit)
}

/**
 * Horizontal position of a time in a plot of the given width.
 */
export function timeToPx(time: number, range: TimelineRange, width: number): number {
  return ((time - range.start) / (range.end - range.start)) * width
}

/**
 * Time at a horizontal position, clamped to the plot.
 */
export function pxToTime(px: number, range: TimelineRange, width: number): number {
  return range.start + (Math.min(Math.max(px, 0), width) / Math.max(width, 1)) * (range.end - range.start)
}
