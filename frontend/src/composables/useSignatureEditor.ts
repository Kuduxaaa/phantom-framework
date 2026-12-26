/**
 * State and actions of the signature editor: the YAML draft of the active
 * signature, a readable summary of it, debounced backend validation (only
 * the latest answer is kept), save and revert, duplicate into a user copy,
 * enable or disable, and delete.
 */

import { computed, onMounted, ref, watch } from 'vue'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import { signatureCopy } from '@/utils/menus/signature'
import { summarizeSignature, type SignatureSummary } from '@/utils/signatureSummary'
import { errorsOf } from '@/utils/signatureValidation'
import { useSignatureValidation } from './useSignatureValidation'

export function useSignatureEditor() {
  const templates = useTemplatesStore()

  const ui = useUiStore()

  const draft = ref<string>('')

  const saving = ref<boolean>(false)

  const duplicating = ref<boolean>(false)

  const toggling = ref<boolean>(false)

  const confirmingDelete = ref<boolean>(false)

  const deleting = ref<boolean>(false)

  const isUser = computed<boolean>(() => templates.active?.source === 'user')

  const loadedYaml = computed<string | null>(() =>
    templates.detail && String(templates.detail.id) === templates.activeId ? templates.detail.template : null,
  )

  const dirty = computed<boolean>(() => loadedYaml.value !== null && draft.value !== loadedYaml.value)

  const validation = useSignatureValidation(draft, isUser, loadedYaml)
  const status = validation.status

  const summary = computed<SignatureSummary | null>(() => (draft.value ? summarizeSignature(draft.value) : null))

  const successRate = computed<string>(() => {
    const t = templates.active

    if (!t || !t.execution_count) {
      return '0.0'
    }

    return ((t.success_count / t.execution_count) * 100).toFixed(1)
  })

  const footer = computed<string>(
    () => `${templates.items.length} templates · ${templates.items.filter((t) => t.is_active).length} active`,
  )

  onMounted(() => {
    if (!templates.loaded) {
      templates.load().catch(ui.fail)
    }
  })

  watch(
    loadedYaml,
    (yaml) => {
      draft.value = yaml ?? ''
      confirmingDelete.value = false
      validation.schedule()
    },
    { immediate: true },
  )

  watch(draft, () => {
    if (isUser.value && loadedYaml.value !== null) {
      validation.schedule()
    }
  })

  async function save(): Promise<void> {
    const template = templates.active

    if (!template || !isUser.value) {
      return
    }

    saving.value = true

    try {
      const saved = await templates.save(template.pk, draft.value)
      ui.notify(`Saved ${saved.name}`)
    } catch (error) {
      const errors = errorsOf(error)

      if (errors.length) {
        validation.reject('Not saved · fix the errors below', errors)
      } else {
        ui.fail(error)
      }
    } finally {
      saving.value = false
    }
  }

  /**
   * Create an editable user copy of the active signature
   * (`signatureCopy`).
   */
  async function duplicate(): Promise<void> {
    const template = templates.active

    if (!template || loadedYaml.value === null) {
      return
    }

    const copy = signatureCopy(loadedYaml.value, template.signature_id, template.name)

    duplicating.value = true

    try {
      const created = await templates.create(copy)

      ui.notify(`Created ${created.name}`)
    } catch (error) {
      const errors = errorsOf(error)

      ui.fail(errors.length ? new Error(errors.join('; ')) : error)
    } finally {
      duplicating.value = false
    }
  }

  async function setEnabled(enabled: boolean): Promise<void> {
    const template = templates.active

    if (!template) {
      return
    }

    toggling.value = true

    try {
      await templates.setEnabled(template.pk, enabled)
    } catch (error) {
      ui.fail(error)
    } finally {
      toggling.value = false
    }
  }

  async function remove(): Promise<void> {
    const template = templates.active

    if (!template || !isUser.value) {
      return
    }

    deleting.value = true

    try {
      await templates.remove(template.pk)
      ui.notify(`Deleted ${template.name}`)

      if (templates.activeId) {
        await templates.setActive(templates.activeId)
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      deleting.value = false
      confirmingDelete.value = false
    }
  }

  /**
   * Drop unsaved edits and return to the saved source.
   */
  function revert(): void {
    draft.value = loadedYaml.value ?? ''
  }

  function select(id: string): void {
    if (id !== templates.activeId) {
      templates.setActive(id).catch(ui.fail)
    }
  }

  return {
    templates,
    ui,
    draft,
    status,
    saving,
    duplicating,
    toggling,
    confirmingDelete,
    deleting,
    isUser,
    loadedYaml,
    dirty,
    summary,
    successRate,
    footer,
    save,
    duplicate,
    setEnabled,
    remove,
    revert,
    select,
  }
}
