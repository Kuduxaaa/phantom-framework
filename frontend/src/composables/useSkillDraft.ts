/**
 * The SKILL.md draft of the Skills page: the open skill's text, or the
 * starter of a new one. The backend validates it while the user types
 * (debounced; only the latest answer is kept) in the library it will be
 * saved to, and Save creates the skill or adds a version.
 */

import { computed, ref, watch } from 'vue'
import type { YamlStatus } from '@/components/organisms/PYamlEditor.vue'
import { skillsApi } from '@/api/resources'
import type { SkillIssue } from '@/api/skillTypes'
import { t, tn } from '@/i18n'
import { useSkillsStore } from '@/stores/skills'
import { useUiStore } from '@/stores/ui'
import { editable } from '@/utils/skills/library'
import { STARTER_SKILL } from '@/utils/skills/starter'

const VALIDATE_AFTER_MS = 400

function issue(item: SkillIssue): string {
  return item.field ? `${item.field}: ${item.message}` : item.message
}

export function useSkillDraft() {
  const skills = useSkillsStore()
  const ui = useUiStore()

  const draft = ref<string>('')
  const saving = ref<boolean>(false)
  const status = ref<YamlStatus>({ state: 'idle' })

  const original = computed<string | null>(() => (skills.creating ? STARTER_SKILL : skills.markdown))
  const canEdit = computed<boolean>(() => skills.creating || (skills.detail !== null && editable(skills.detail)))
  const dirty = computed<boolean>(() => original.value !== null && draft.value !== original.value)

  let timer: ReturnType<typeof setTimeout> | undefined
  let ticket = 0

  async function validate(): Promise<void> {
    const mine = ++ticket

    try {
      const report = await skillsApi.validate(draft.value)

      if (mine !== ticket) {
        return
      }

      if (!report.valid) {
        status.value = { state: 'invalid', message: tn('skills.source.problems', report.errors.length), errors: report.errors.map(issue) }
      } else {
        const notes = [...report.warnings.map(issue), ...report.flags.map((flag) => `${flag.location}:${flag.line} ${flag.excerpt}`)]

        status.value = {
          state:   'valid',
          message: notes.length ? tn('skills.source.warnings', notes.length) : t('skills.source.valid'),
          errors:  notes,
        }
      }
    } catch (error) {
      if (mine === ticket) {
        status.value = { state: 'invalid', message: error instanceof Error ? error.message : String(error) }
      }
    }
  }

  function schedule(): void {
    clearTimeout(timer)

    if (!canEdit.value) {
      status.value = { state: 'idle' }

      return
    }

    status.value = { state: 'checking', message: t('skills.source.checking') }
    timer = setTimeout(() => void validate(), VALIDATE_AFTER_MS)
  }

  watch(original, (text) => {
    draft.value = text ?? ''
    schedule()
  }, { immediate: true })

  watch(draft, (text) => {
    if (text !== original.value || skills.creating) {
      schedule()
    }
  })

  async function save(): Promise<void> {
    if (saving.value || status.value.state === 'invalid') {
      return
    }

    saving.value = true

    try {
      if (skills.creating) {
        const created = await skills.create(draft.value)

        ui.notify(t('skills.done.created', { name: created.name }))
      } else if (skills.detail) {
        const before = skills.detail.number
        const saved = await skills.save(skills.detail, draft.value)

        ui.notify(saved.number === before ? t('skills.done.unchanged') : t('skills.done.saved', { name: saved.name, version: saved.version }))
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      saving.value = false
    }
  }

  function revert(): void {
    draft.value = original.value ?? ''
  }

  return { draft, saving, status, canEdit, dirty, save, revert }
}
