import { describe, expect, it } from 'vitest'
import type { SkillSummary } from '@/api/skillTypes'
import { menuIds } from '@/utils/menus/types'
import { skillMenu } from '@/utils/menus/skill'
import { editable, skillExportUrl } from '@/utils/skills/library'

function skill(scope: SkillSummary['scope'], extra: Partial<SkillSummary> = {}): SkillSummary {
  return {
    id: 'finding-validation', scope, name: 'Finding validation', summary: '',
    category: 'finding-validation', version: '1.0.0', number: 1, enabled: true,
    read_only: scope === 'builtin', origin: 'builtin', author: 'Phantom', license: '', applies_to: {},
    requires_grants: [], checklist_count: 0, sections: [], flag_count: 0, shadows: [], updated_at: null, ...extra,
  }
}

describe('skill library', () => {
  it('never lets a built-in skill be edited', () => {
    expect(editable(skill('builtin'))).toBe(false)
    expect(editable(skill('global'))).toBe(true)
  })

  it('builds export links, with a layer when asked', () => {
    expect(skillExportUrl('x')).toBe('/api/v1/skills/x/export')
    expect(skillExportUrl('x', 'builtin')).toBe('/api/v1/skills/x/export?scope=builtin')
  })
})

describe('skill menu', () => {
  it('offers customize for built-in skills and delete only for owned ones', () => {
    expect(menuIds(skillMenu(skill('builtin')))).toEqual(['open', 'disable', 'customize', 'export', 'copy'])
    expect(menuIds(skillMenu(skill('global', { enabled: false })))).toEqual(['open', 'enable', 'export', 'copy', 'delete'])
  })
})
