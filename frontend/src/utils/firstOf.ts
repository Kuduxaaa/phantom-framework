/**
 * The first items of a long list, to show before the rest is asked for.
 * One item is never left out: its own line takes no more room than the
 * button would.
 */
export function firstOf<T>(items: T[], whole: boolean, first = 5): T[] {
  return whole || items.length <= first + 1 ? items : items.slice(0, first)
}
