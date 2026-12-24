/**
 * The changes a skill's row menu and its head share: turn on or off,
 * customize (copy into the user's library),
 * export the SKILL.md, copy the id and delete. Each reports with a toast;
 * a refused change shows the backend's reason.
 */

import { ref } from 'vue'
import type { SkillSummary } from '@/api/skillTypes'
import { t } from '@/i18n'
import { useSkillsStore } from '@/stores/skills'
import { useUiStore } from '@/stores/ui'
import { skillExportUrl } from '@/utils/skills/library'

export function useSkillActions() {
  const skills = useSkillsStore()
  const ui = useUiStore()

  const busy = ref<boolean>(false)

  async function attempt(action: () => Promise<unknown>, message: string): Promise<boolean> {
    busy.value = true

    try {
      await action()
      ui.notify(message)

      return true
    } catch (error) {
      ui.fail(error)

      return false
    } finally {
      busy.value = false
    }
  }

  function setEnabled(skill: SkillSummary, enabled: boolean): Promise<boolean> {
    return attempt(() => skills.setEnabled(skill, enabled), t(enabled ? 'skills.done.enabled' : 'skills.done.disabled', { name: skill.name }))
  }

  function customize(skill: SkillSummary): Promise<boolean> {
    return attempt(() => skills.copy(skill), t('skills.done.copied', { name: skill.name }))
  }

  function remove(skill: SkillSummary): Promise<boolean> {
    return attempt(() => skills.remove(skill), t('skills.done.deleted', { name: skill.name }))
  }

  /**
   * Download the skill's current SKILL.md through the browser.
   */
  function exportSkill(skill: SkillSummary): void {
    const link = document.createElement('a')

    link.href = skillExportUrl(skill.id, skill.scope)
    link.download = `${skill.id}.md`
    link.click()
  }

  async function copyId(skill: SkillSummary): Promise<void> {
    try {
      await navigator.clipboard.writeText(skill.id)
      ui.notify(t('skills.done.idCopied'))
    } catch (error) {
      ui.fail(error)
    }
  }

  return { busy, setEnabled, customize, remove, exportSkill, copyId }
}
