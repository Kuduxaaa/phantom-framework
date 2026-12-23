import { describe, expect, it } from 'vitest'
import type { ProxyEntry } from '@/types'
import {
  bucketize,
  isTimelineError,
  latencyPoints,
  timelineExtent,
  timelineHosts,
  timelineStats,
  timelineTicks,
  zoomWindow,
  TIMELINE_MIN_SPAN,
} from '../timeline'

function entry(ts: number, fields: Partial<ProxyEntry> = {}): ProxyEntry {
  return { ts, status: 200, dur: 10, size: 100, host: 'a.test', error: null, ...fields } as ProxyEntry
}

describe('isTimelineError', () => {
  it('counts 5xx and failed requests, not refusals', () => {
    expect(isTimelineError(entry(0, { status: 403 }))).toBe(false)
    expect(isTimelineError(entry(0, { status: 500 }))).toBe(true)
    expect(isTimelineError(entry(0, { status: 0, error: 'refused' }))).toBe(true)
    expect(isTimelineError(entry(0, { status: 302 }))).toBe(false)
  })
})

describe('timelineExtent', () => {
  it('returns the unit range for no entries', () => {
    expect(timelineExtent([])).toEqual({ start: 0, end: 1 })
  })

  it('pads a short history by half the minimum span on each side', () => {
    const range = timelineExtent([entry(10_000), entry(10_500)])

    expect(range).toEqual({ start: 10_000 - TIMELINE_MIN_SPAN / 2, end: 10_500 + TIMELINE_MIN_SPAN / 2 })
  })

  it('keeps a long history as is', () => {
    expect(timelineExtent([entry(0), entry(60_000)])).toEqual({ start: 0, end: 60_000 })
  })
})

describe('bucketize', () => {
  it('splits successes and errors and averages timed latency', () => {
    const buckets = bucketize([entry(0, { dur: 20 }), entry(1, { status: 500, dur: 0 }), entry(9), entry(20)], { start: 0, end: 10 }, 2)

    expect(buckets).toHaveLength(2)
    expect(buckets[0]).toMatchObject({ start: 0, end: 5, ok: 1, errors: 1, latency: 20 })
    expect(buckets[1]).toMatchObject({ ok: 1, errors: 0, latency: 10 })
  })

  it('puts the range end into the last bucket', () => {
    expect(bucketize([entry(10)], { start: 0, end: 10 }, 4)[3]!.ok).toBe(1)
  })
})

describe('zoomWindow', () => {
  const extent = { start: 0, end: 100_000 }

  it('zooms in around the pivot', () => {
    const next = zoomWindow(extent, extent, 50_000, false)

    expect(next).toEqual({ start: 10_000, end: 90_000 })
  })

  it('returns null once the window covers the extent', () => {
    expect(zoomWindow({ start: 10_000, end: 90_000 }, extent, 50_000, true)).toBeNull()
  })

  it('never shrinks below the minimum span', () => {
    const next = zoomWindow({ start: 0, end: 2100 }, extent, 1000, false)

    expect(next!.end - next!.start).toBe(TIMELINE_MIN_SPAN)
  })
})

describe('timelineTicks', () => {
  it('spaces one label per 140 px across the width', () => {
    const ticks = timelineTicks({ start: 0, end: 60_000 }, 420)

    expect(ticks).toHaveLength(4)
    expect(ticks[0]!.px).toBe(0)
    expect(ticks[3]!.px).toBe(420)
  })
})

describe('latencyPoints', () => {
  it('skips untimed buckets and puts the slowest at the top of the scale', () => {
    const buckets = [
      { start: 0, end: 1, ok: 1, errors: 0, latency: 0 },
      { start: 1, end: 2, ok: 1, errors: 0, latency: 100 },
    ]
    const points = latencyPoints(buckets, 10, { top: 0, height: 100 })

    expect(points).toEqual([{ index: 1, x: 15, y: 100 - 92 }])
  })
})

describe('timelineStats', () => {
  it('reports counts, latencies and bytes', () => {
    const stats = timelineStats([entry(0, { dur: 10 }), entry(1, { dur: 30, status: 500 }), entry(2, { dur: 20 })])
    const byLabel = Object.fromEntries(stats.map((stat) => [stat.label, stat.value]))

    expect(byLabel).toMatchObject({ Requests: '3', Errors: '1', 'Median latency': '20 ms', 'p95 latency': '30 ms' })
  })

  it('leaves requests held by Intercept out of the latency', () => {
    const stats = timelineStats([entry(0, { dur: 14_000, intercepted: true }), entry(1, { dur: 20 })])

    expect(stats[3]!.value).toBe('20 ms')
  })

  it('shows dashes without timed requests', () => {
    expect(timelineStats([])[2]!.value).toBe('—')
  })
})

describe('timelineHosts', () => {
  it('ranks hosts by count with a share of the busiest', () => {
    const hosts = timelineHosts([entry(0, { host: 'b' }), entry(1, { host: 'a' }), entry(2, { host: 'a', status: 503 })])

    expect(hosts.map((row) => row.host)).toEqual(['a', 'b'])
    expect(hosts[0]).toMatchObject({ count: 2, errors: 1, share: 1 })
    expect(hosts[1]!.share).toBe(0.5)
  })

  it('caps the table at the limit', () => {
    const many = Array.from({ length: 20 }, (_, index) => entry(index, { host: `h${index}` }))

    expect(timelineHosts(many)).toHaveLength(12)
  })
})
