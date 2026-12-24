/**
 * The menu of a scope entry: edit its details, mark its bounty
 * eligibility, copy its value, remove it (confirmed in the row).
 */

import type { ScopeEligibility, ScopeEntry } from '@/api/types'
import { t } from '@/i18n'
import { grouped, type MenuItem } from './types'

export type ScopeEntryAction = 'edit' | 'eligibility' | `eligibility:${ScopeEligibility}` | 'copy' | 'remove'

const MARKS: ScopeEligibility[] = ['eligible', 'ineligible', 'unknown']

export function scopeEntryMenu(entry: ScopeEntry): MenuItem<ScopeEntryAction>[] {
  return grouped<ScopeEntryAction>(
    [
      { id: 'edit', label: t('workspace.scope.menu.edit'), icon: 'decoder' },
      {
        id:       'eligibility',
        label:    t('workspace.scope.menu.eligibility'),
        icon:     'star',
        children: MARKS.map((mark) => ({ id: `eligibility:${mark}` as const, label: t(`workspace.scope.eligibility.${mark}`), checked: entry.eligibility === mark })),
      },
    ],
    [{ id: 'copy', label: t('workspace.scope.menu.copy'), icon: 'copy' }],
    [{ id: 'remove', label: t('workspace.scope.menu.remove'), icon: 'trash', danger: true, shortcut: 'Del' }],
  )
}
