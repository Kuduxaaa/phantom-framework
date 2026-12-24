/**
 * Pure helpers that merge a batch of live captures into the history.
 *
 * Captures arrive oldest first; the history lists newest first. Merging a
 * whole batch at once replaces the list a single time, so the table and
 * everything derived from it recompute once per batch, not once per
 * capture.
 */

import type { HostSummary } from '@/api/types'

interface Row {
  id: number
}

export interface Prepended<T> {
  /** The merged list; the same list when nothing is new. */
  rows:  T[]
  /** The rows that were new, newest first. */
  added: T[]
}

/**
 * The list with `incoming` (oldest first) added on top, newest first,
 * without rows already listed or repeated in the batch, cut to `max`.
 */
export function prependFlows<T extends Row>(current: T[], incoming: T[], max: number = Infinity): Prepended<T> {
  const known = new Set(current.map((row) => row.id))
  const fresh: T[] = []

  for (let index = incoming.length - 1; index >= 0; index -= 1) {
    const row = incoming[index]!

    if (!known.has(row.id)) {
      known.add(row.id)
      fresh.push(row)
    }
  }

  if (!fresh.length) {
    return { rows: current, added: fresh }
  }

  const merged = fresh.concat(current)

  return { rows: merged.length > max ? merged.slice(0, max) : merged, added: fresh }
}

/**
 * Count new captures into the host list, apart for traffic in and out
 * of scope as the backend counts it: bump known hosts, append new
 * ones in order of first appearance. Mutates and returns `hosts`.
 */
export function countHosts(hosts: HostSummary[], added: Array<{ host: string; in_scope: boolean }>): HostSummary[] {
  const key = (item: { host: string; in_scope: boolean }): string => `${item.host}|${item.in_scope}`
  const byHost = new Map(hosts.map((item) => [key(item), item]))

  for (const entry of added) {
    const known = byHost.get(key(entry))

    if (known) {
      known.count += 1
    } else {
      const item = { host: entry.host, in_scope: entry.in_scope, count: 1 }

      hosts.push(item)
      byHost.set(key(item), item)
    }
  }

  return hosts
}
