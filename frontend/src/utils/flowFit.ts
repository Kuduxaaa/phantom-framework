/**
 * Fitting the HTTP history columns into the width the table has.
 *
 * The remembered layout says which columns the user wants and how wide.
 * This decides what is actually drawn, without changing that layout:
 *
 *   - Tags is left out while no listed row has a tag, at any width.
 *   - Host is no wider than the longest host listed needs, unless the
 *     user set its width.
 *   - When the columns do not fit, the table gives up room in this
 *     order until they do: Path shrinks to 200px and Host to 140px,
 *     Tags goes, Path then Host shrink to their minimum, then Source,
 *     Captured at and Type go. Path always takes whatever is left.
 *   - Bookmark, #, Method, Status, Size and Time are never hidden or
 *     shrunk, so the right edge of the table is never cut. Only when
 *     even these do not fit does the table scroll sideways.
 *
 * A width of 0 means not measured yet and only applies the Tags rule.
 * Pure, so the rules are tested without a browser.
 */

import type { FlowColumn } from '@/composables/useFlowTablePrefs'
import { COLUMN_META } from '@/utils/flowColumns'

export interface FitColumn {
  id:   FlowColumn
  size: number
}

export interface FitRoom {
  available: number
  hasTags:   boolean
  host?:     number
}

export interface FlowFit {
  hidden: Set<FlowColumn>
  sizes:  Partial<Record<FlowColumn, number>>
}

type FitStep = { shrink: FlowColumn; to: number } | { drop: FlowColumn }

const STEPS: FitStep[] = [
  { shrink: 'path', to: 200 },
  { shrink: 'host', to: 140 },
  { drop: 'tags' },
  { shrink: 'path', to: COLUMN_META.path.min },
  { shrink: 'host', to: COLUMN_META.host.min },
  { drop: 'source' },
  { drop: 'time' },
  { drop: 'mime' },
]

/**
 * The columns to leave out and the width to draw each shown one at.
 *
 * Args:
 *     columns: The columns the user has turned on, in order, with their
 *         remembered widths.
 *     room: The width available to the row in pixels, whether any
 *         listed row has a tag, and the width the longest host needs.
 */
export function fitFlowColumns(columns: FitColumn[], room: FitRoom): FlowFit {
  const hidden = new Set<FlowColumn>()
  const sizes: Partial<Record<FlowColumn, number>> = {}

  columns.forEach((column) => { sizes[column.id] = column.size })

  if (!room.hasTags) {
    hidden.add('tags')
  }

  if (room.host !== undefined && sizes.host !== undefined) {
    sizes.host = Math.min(sizes.host, Math.max(COLUMN_META.host.min, room.host))
  }

  const need = (): number => columns.reduce((sum, column) => sum + (hidden.has(column.id) ? 0 : sizes[column.id]!), 0)

  if (room.available <= 0) {
    return { hidden, sizes }
  }

  for (const step of STEPS) {
    const over = need() - room.available

    if (over <= 0) {
      break
    }

    if ('drop' in step) {
      hidden.add(step.drop)

      continue
    }

    const current = sizes[step.shrink]

    if (current !== undefined) {
      sizes[step.shrink] = Math.max(Math.min(current, step.to), current - over)
    }
  }

  return { hidden, sizes }
}
