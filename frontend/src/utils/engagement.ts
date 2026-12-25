/**
 * Helpers of the workspace's engagement card: an empty window, the days of
 * the week in order, and the editable copy of read rules.
 */

import type { DayName, Engagement, EngagementRules, EngagementWindow } from '@/api/types'

const MAX_BUDGET = 100_000_000

export const DAYS: DayName[] = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']

/**
 * A weekday office-hours window to start from.
 */
export function newWindow(): EngagementWindow {
  return { days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '09:00', end: '18:00' }
}

/**
 * The rules part of a read engagement, as an editable copy.
 */
export function editable(engagement: Engagement): EngagementRules {
  return {
    active_testing: engagement.active_testing,
    windows:        engagement.windows.map((window) => ({ ...window, days: [...window.days] })),
    timezone:       engagement.timezone,
    starts_on:      engagement.starts_on,
    ends_on:        engagement.ends_on,
    daily_budget:   engagement.daily_budget,
  }
}

/**
 * The daily budget a field holds: a whole number from 1, null for no
 * limit when it is empty, undefined when it is neither.
 */
export function budgetOf(text: string): number | null | undefined {
  const value = text.trim()

  if (!value) {
    return null
  }

  return /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= MAX_BUDGET ? Number(value) : undefined
}

/**
 * Toggle a day in a window, keeping week order and at least one day.
 */
export function toggleDay(window: EngagementWindow, day: DayName): EngagementWindow {
  const has = window.days.includes(day)

  if (has && window.days.length === 1) {
    return window
  }

  const days = has ? window.days.filter((item) => item !== day) : [...window.days, day]

  return { ...window, days: DAYS.filter((item) => days.includes(item)) }
}

/**
 * Time zones this browser knows, the current one first.
 */
export function zones(current: string): string[] {
  const all = typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : ['UTC']

  return [current, ...all.filter((zone) => zone !== current)]
}
