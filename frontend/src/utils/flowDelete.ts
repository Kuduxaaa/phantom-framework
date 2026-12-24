/**
 * Pure helpers for deleting requests from the history: which row to open
 * next, and lists without the deleted rows.
 */

/**
 * The row to open after deleting `removed`: the first kept row after the
 * open one in display order, otherwise the closest kept row before it.
 * Null when nothing is left, or when the open row is not deleted (it
 * stays open).
 */
export function nextAfterDelete(ordered: number[], removed: ReadonlySet<number>, current: number | null): number | null {
  if (current === null) {
    return null
  }

  if (!removed.has(current)) {
    return current
  }

  const index = ordered.indexOf(current)

  if (index < 0) {
    return ordered.find((id) => !removed.has(id)) ?? null
  }

  for (let next = index + 1; next < ordered.length; next += 1) {
    if (!removed.has(ordered[next]!)) {
      return ordered[next]!
    }
  }

  for (let previous = index - 1; previous >= 0; previous -= 1) {
    if (!removed.has(ordered[previous]!)) {
      return ordered[previous]!
    }
  }

  return null
}

/**
 * The list without the deleted entries; the same array when nothing was
 * removed, so watchers do not fire for nothing.
 */
export function withoutIds<T extends { id: number }>(list: T[], removed: ReadonlySet<number>): T[] {
  return list.some((entry) => removed.has(entry.id)) ? list.filter((entry) => !removed.has(entry.id)) : list
}

/**
 * "1 request" / "3 requests".
 */
export function requestCount(count: number): string {
  return `${count.toLocaleString()} ${count === 1 ? 'request' : 'requests'}`
}

/**
 * The outcome of a delete, saying how many requests stayed because they
 * are evidence of a finding.
 */
export function withKept(outcome: string, kept: number): string {
  return kept ? `${outcome}. Kept ${requestCount(kept)} linked to findings` : outcome
}
