/**
 * Helpers of the skill library: the download address of a skill and
 * whether it can be edited.
 */

import { API_BASE } from '@/api/http'
import type { SkillScope, SkillSummary } from '@/api/skillTypes'

/**
 * Where a skill's SKILL.md is downloaded; `scope` reads one layer (ids
 * are slugs, safe in a path).
 */
export function skillExportUrl(id: string, scope?: SkillScope): string {
  const url = `${API_BASE}/skills/${id}/export`

  return scope ? `${url}?scope=${scope}` : url
}

/**
 * Whether the user may edit a skill's content (built-in skills are read-only).
 */
export function editable(skill: Pick<SkillSummary, 'scope' | 'read_only'>): boolean {
  return skill.scope !== 'builtin' && !skill.read_only
}
