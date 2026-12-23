/**
 * Ages as short as they get, for the right edge of lists.
 */

import { shortNow, shortUnit } from '@/i18n/format'

/**
 * Compact age for the activity column ("now", "8m", "3h", "2d", "5w", "1y").
 */
export function shortAge(date: Date, now = Date.now()): string {
  const minutes = Math.round((now - date.getTime()) / 60_000)

  if (minutes < 1) {
    return shortNow()
  }

  if (minutes < 60) {
    return shortUnit(minutes, 'minutes')
  }

  const hours = Math.round(minutes / 60)

  if (hours < 24) {
    return shortUnit(hours, 'hours')
  }

  const days = Math.round(hours / 24)

  if (days < 7) {
    return shortUnit(days, 'days')
  }

  const weeks = Math.round(days / 7)

  return weeks < 52 ? shortUnit(weeks, 'weeks') : shortUnit(Math.round(weeks / 52), 'years')
}
