/**
 * State of an import of Nuclei templates: the chosen file, what importing
 * it would do (nothing is stored), whether the new ones are turned on,
 * and the import itself.
 */

import { computed, ref } from 'vue'
import { signaturesApi } from '@/api/resources'
import type { SignatureImportResult } from '@/api/types'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'

/**
 * A file with more templates than this starts with them turned off, as
 * every one that is on runs in every scan.
 */
const TURN_ON_UP_TO = 100

export function useNucleiImport() {
  const templates = useTemplatesStore()
  const ui = useUiStore()

  const file = ref<File | null>(null)
  const preview = ref<SignatureImportResult | null>(null)
  const error = ref<string | null>(null)
  const checking = ref<boolean>(false)
  const importing = ref<boolean>(false)
  const active = ref<boolean>(true)

  const count = computed<number>(() => (preview.value ? preview.value.added + preview.value.changed : 0))

  async function choose(selected: File | null): Promise<void> {
    file.value = selected
    preview.value = null
    error.value = null

    if (!selected) return

    checking.value = true

    try {
      const result = await signaturesApi.importNuclei(selected, { dry_run: true })

      if (file.value !== selected) return

      preview.value = result
      active.value = result.added <= TURN_ON_UP_TO
    } catch (failure) {
      if (file.value === selected) error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      if (file.value === selected) checking.value = false
    }
  }

  /**
   * Store the templates; resolves to whether it succeeded.
   */
  async function run(): Promise<boolean> {
    if (!file.value || importing.value) return false

    importing.value = true

    try {
      const result = await signaturesApi.importNuclei(file.value, { active: active.value })
      const total = result.added + result.changed

      await templates.refresh()
      ui.notify(`Imported ${total.toLocaleString()} ${total === 1 ? 'signature' : 'signatures'}`)

      return true
    } catch (failure) {
      ui.fail(failure)

      return false
    } finally {
      importing.value = false
    }
  }

  function reset(): void {
    file.value = null
    preview.value = null
    error.value = null
    checking.value = false
    active.value = true
  }

  return { file, preview, error, checking, importing, active, count, choose, run, reset }
}
