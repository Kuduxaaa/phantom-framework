/**
 * Facts of a diagnostic check in words: sizes in bytes as sizes, flags
 * as yes or no, groups as their parts, empty values left out.
 */

import { t } from '@/i18n'
import { formatBytes } from '@/utils/format'

const BYTES = new Set(['free_bytes', 'total_bytes'])

/**
 * One fact as `label value`, or null when it says nothing.
 */
export function factText(key: string, value: unknown): string | null {
  if (value === null || value === '') {
    return null
  }

  const label = key.replace(/_bytes$/, '').replace(/_/g, ' ')

  if (BYTES.has(key) && typeof value === 'number') {
    return `${label} ${formatBytes(value)}`
  }

  if (typeof value === 'boolean') {
    return `${label} ${value ? t('settings.diagnostics.yes') : t('settings.diagnostics.no')}`
  }

  if (typeof value === 'object') {
    const parts = Object.entries(value as Record<string, unknown>).map(([name, part]) => factText(name, part)).filter(Boolean)

    return parts.length ? `${label}: ${parts.join(', ')}` : null
  }

  return `${label} ${String(value)}`
}
