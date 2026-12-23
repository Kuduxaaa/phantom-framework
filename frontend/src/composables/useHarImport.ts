/**
 * State of a HAR import: the chosen file, its dry-run preview (nothing is
 * stored), the in-scope-only option, and the import itself. The history
 * reloads on the backend's `proxy.imported` event.
 *
 * `importer` reads the file with an enabled plugin's importer instead of
 * as HAR; its entries go through the same checks and preview.
 */

import { computed, ref } from 'vue'
import type { HarImportOptions, HarImportResult } from '@/api/harTypes'
import type { PluginContribution } from '@/api/pluginTypes'
import { proxyApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { importCount } from '@/utils/har'

const PREVIEW_ROWS = 12

export function useHarImport() {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const file = ref<File | null>(null)
  const preview = ref<HarImportResult | null>(null)
  const error = ref<string | null>(null)
  const checking = ref<boolean>(false)
  const importing = ref<boolean>(false)
  const inScopeOnly = ref<boolean>(false)
  const importer = ref<PluginContribution | null>(null)

  function through(): Pick<HarImportOptions, 'plugin' | 'importer'> {
    return importer.value ? { plugin: importer.value.plugin, importer: importer.value.id } : {}
  }

  const count = computed<number>(() => (preview.value ? importCount(preview.value, inScopeOnly.value) : 0))

  async function choose(selected: File | null): Promise<void> {
    file.value = selected
    preview.value = null
    error.value = null

    const vaultId = vaults.activeId

    if (!selected || vaultId === null) {
      return
    }

    checking.value = true

    try {
      preview.value = await proxyApi.importHar(vaultId, selected, { dry_run: true, preview: PREVIEW_ROWS, ...through() })
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      checking.value = false
    }
  }

  /**
   * Store the flows; resolves to whether it succeeded.
   */
  async function run(): Promise<boolean> {
    const vaultId = vaults.activeId

    if (!file.value || vaultId === null || importing.value) {
      return false
    }

    importing.value = true

    try {
      const result = await proxyApi.importHar(vaultId, file.value, { in_scope_only: inScopeOnly.value, preview: 0, ...through() })

      ui.notify(`Imported ${result.imported.toLocaleString()} ${result.imported === 1 ? 'request' : 'requests'}`)

      return true
    } catch (failure) {
      ui.fail(failure)

      return false
    } finally {
      importing.value = false
    }
  }

  /**
   * Read the file as HAR (null) or with a plugin importer; the chosen
   * file is checked again.
   */
  async function use(next: PluginContribution | null): Promise<void> {
    importer.value = next

    if (file.value) {
      await choose(file.value)
    }
  }

  function reset(): void {
    file.value = null
    preview.value = null
    error.value = null
    inScopeOnly.value = false
    importer.value = null
  }

  return { file, preview, error, checking, importing, inScopeOnly, importer, count, choose, use, run, reset }
}

export type HarImportState = ReturnType<typeof useHarImport>
