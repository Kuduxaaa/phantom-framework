/**
 * The menu of a skill in the library: open, turn on or off, customize a
 * skill the user does not own (copy it into their library), export its SKILL.md, copy its id, and delete one
 * the user owns (confirmed in the row).
 */

import type { SkillSummary } from '@/api/skillTypes'
import { t } from '@/i18n'
import { grouped, type MenuItem } from './types'

export type SkillAction = 'open' | 'enable' | 'disable' | 'customize' | 'export' | 'copy' | 'delete'

export function skillMenu(skill: SkillSummary): MenuItem<SkillAction>[] {
  return grouped<SkillAction>(
    [
      { id: 'open', label: t('menus.common.open'), icon: 'skill', shortcut: '↵' },
      skill.enabled ? { id: 'disable', label: t('menus.skill.disable'), icon: 'pause' } : { id: 'enable', label: t('menus.skill.enable'), icon: 'play' },
    ],
    [
      skill.scope === 'builtin' && { id: 'customize', label: t('menus.skill.customize'), icon: 'copy' },
      { id: 'export', label: t('menus.skill.export'), icon: 'download' },
      { id: 'copy', label: t('menus.skill.copyId'), icon: 'copy' },
    ],
    [
      skill.scope !== 'builtin' && { id: 'delete', label: t('menus.common.delete'), icon: 'trash', danger: true, shortcut: 'Del', handoff: true },
    ],
  )
}
