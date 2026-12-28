/**
 * State of a source-code check: the chosen zip, its dry-run preview
 * (nothing is stored, kept or run), and the check itself, which creates
 * findings from what it saw. The findings list reloads on success.
 */

import { ref } from 'vue'
import type { FindingImportResult } from '@/api/types'
import { findingsApi } from '@/api/resources'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'

export function useSourceCheck(targetId: number) {
  const findings = useFindingsStore()
  const ui = useUiStore()

  const file = ref<File | null>(null)
  const preview = ref<FindingImportResult | null>(null)
  const error = ref<string | null>(null)
  const checking = ref<boolean>(false)
  const importing = ref<boolean>(false)

  async function choose(selected: File | null): Promise<void> {
    file.value = selected
    preview.value = null
    error.value = null

    if (!selected) {
      return
    }

    checking.value = true

    try {
      preview.value = await findingsApi.checkSource(selected, targetId, true)
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      checking.value = false
    }
  }

  /**
   * Save what the preview found; resolves to whether it succeeded.
   */
  async function run(): Promise<boolean> {
    if (!file.value || importing.value) {
      return false
    }

    importing.value = true

    try {
      const result = await findingsApi.checkSource(file.value, targetId, false)

      ui.notify(result.created ? `${result.created} new ${result.created === 1 ? 'finding' : 'findings'}` : result.notes[0] ?? 'Nothing new')

      if (result.created) {
        await findings.load()
      }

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
  }

  return { file, preview, error, checking, importing, choose, run, reset }
}

export type SourceCheckState = ReturnType<typeof useSourceCheck>
