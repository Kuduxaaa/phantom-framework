/**
 * Locale-aware formatting of numbers, dates, ages and sizes.
 *
 * Numbers and dates go through `Intl` with the active language (digit
 * grouping «1 234», decimal comma «12,3», month names). Compact ages and
 * units come from the `time` catalogue, so English keeps its terse
 * "8m ago" / "12.3K" and Russian reads «8 мин назад» / «12,3 КБ».
 * Every helper is reactive inside templates and computeds.
 */

import { activeLocale, t } from './index'

const MINUTE = 60_000

/**
 * A number with the language's grouping: "1,234" / «1 234».
 */
export function formatNumber(value: number, options?: Intl.NumberFormatOptions): string {
  return new Intl.NumberFormat(activeLocale(), options).format(value)
}

/**
 * A number with a fixed count of decimals and no grouping, like
 * `toFixed` but with the language's decimal mark: "12.3" / «12,3».
 */
export function formatFixed(value: number, digits = 1): string {
  return formatNumber(value, { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false })
}

/**
 * A date or time through `Intl.DateTimeFormat` in the active language.
 */
export function formatDate(value: Date, options: Intl.DateTimeFormatOptions = { dateStyle: 'medium' }): string {
  return new Intl.DateTimeFormat(activeLocale(), options).format(value)
}

/**
 * Hours and minutes of a moment: "14:05" (or "2:05 PM" in English).
 */
export function formatClock(value: Date): string {
  return formatDate(value, { hour: '2-digit', minute: '2-digit' })
}

/**
 * Date and time of a moment, for tooltips.
 */
export function formatDateTime(value: Date): string {
  return formatDate(value, { dateStyle: 'medium', timeStyle: 'short' })
}

/**
 * How long ago a moment was: "just now", "8m ago", "3h ago", "2d ago",
 * then the day and month ("May 14" / «14 мая») after a week.
 */
export function timeAgo(value: Date, now = Date.now()): string {
  const minutes = Math.round((now - value.getTime()) / MINUTE)

  if (minutes < 1) {
    return t('time.justNow')
  }

  if (minutes < 60) {
    return t('time.ago.minutes', { n: formatNumber(minutes) })
  }

  const hours = Math.round(minutes / 60)

  if (hours < 24) {
    return t('time.ago.hours', { n: formatNumber(hours) })
  }

  const days = Math.round(hours / 24)

  if (days < 7) {
    return t('time.ago.days', { n: formatNumber(days) })
  }

  return formatDate(value, { month: 'short', day: 'numeric' })
}

/**
 * A signed distance from now in minutes, hours or days: "in 3d",
 * "5m ago", "just now".
 */
export function timeFromNow(value: Date, now = Date.now()): string {
  const delta = value.getTime() - now
  const minutes = Math.round(Math.abs(delta) / MINUTE)

  if (minutes < 1) {
    return t('time.justNow')
  }

  const [amount, unit] = minutes < 60 ? [minutes, 'minutes'] as const : minutes < 1440 ? [Math.round(minutes / 60), 'hours'] as const : [Math.round(minutes / 1440), 'days'] as const
  const n = formatNumber(amount)

  return delta > 0 ? t(`time.in.${unit}`, { n }) : t(`time.ago.${unit}`, { n })
}

export type AgeUnit = 'seconds' | 'minutes' | 'hours' | 'days' | 'weeks' | 'months' | 'years'

/**
 * A compact age or amount of time: "8m", "3h" / «8 мин», «3 ч».
 */
export function shortUnit(amount: number, unit: AgeUnit): string {
  return t(`time.short.${unit}`, { n: formatNumber(amount) })
}

/**
 * The compact word for "now" in age columns.
 */
export function shortNow(): string {
  return t('time.now')
}

/**
 * A short duration in seconds: "42s", then "3m 05s".
 */
export function shortDuration(seconds: number): string {
  if (seconds < 60) {
    return shortUnit(seconds, 'seconds')
  }

  return t('time.duration.minutesSeconds', { m: formatNumber(Math.floor(seconds / 60)), s: String(seconds % 60).padStart(2, '0') })
}

/**
 * A byte count, compact: "523B", "12.3K", "4.2M" / «523 Б», «12,3 КБ».
 */
export function formatBytesCompact(bytes: number): string {
  if (bytes < 1024) {
    return t('time.units.compact.b', { n: formatNumber(bytes, { useGrouping: false }) })
  }

  if (bytes < 1024 * 1024) {
    return t('time.units.compact.k', { n: formatFixed(bytes / 1024) })
  }

  return t('time.units.compact.m', { n: formatFixed(bytes / 1024 / 1024) })
}

/**
 * A byte count with spaced units: "312 B", "12.4 KB", "3.1 MB".
 */
export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return t('time.units.size.b', { n: formatNumber(bytes, { useGrouping: false }) })
  }

  if (bytes < 1048576) {
    return t('time.units.size.kb', { n: formatFixed(bytes / 1024) })
  }

  return bytes < 1073741824
    ? t('time.units.size.mb', { n: formatFixed(bytes / 1048576) })
    : t('time.units.size.gb', { n: formatFixed(bytes / 1073741824) })
}
