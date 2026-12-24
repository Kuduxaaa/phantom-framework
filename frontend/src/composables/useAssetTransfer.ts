/**
 * Export and import the asset inventory (`docs/guides/assets.md`).
 *
 * Export: the filtered inventory as JSON or CSV under the export
 * redaction policy. The backend refuses before streaming when it cannot
 * export (a choice needed, not allowed unmasked), so the export is
 * probed first and the backend's message shown; then the file downloads
 * through a link. Import: a CSV, JSON or OpenAPI text is previewed
 * (dry run) before anything is saved.
 */

import { computed, ref } from 'vue'
import { probe } from '@/api/http'
import { assetsApi } from '@/api/resources'
import type { AssetImportFormat, AssetImportResult, AssetQuery } from '@/api/assetTypes'
import { useRedactionStore } from '@/stores/redaction'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { exportUrl } from '@/utils/assets/export'

export type ImportFormat = AssetImportFormat

export type ImportResult = AssetImportResult

export function useAssetTransfer(query: () => AssetQuery) {
  const redaction = useRedactionStore()
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const busy = ref<boolean>(false)
  const canReveal = computed<boolean>(() => (redaction.policy?.export.mode ?? 'redact') !== 'redact')

  async function exportAs(format: 'json' | 'csv' | 'cyclonedx', reveal: boolean): Promise<void> {
    if (!workspace.ready || busy.value) return

    const url = exportUrl(query(), format, reveal)

    busy.value = true

    try {
      const headers = await probe(url)
      const entries = Number(headers.get('x-phantom-entries') ?? 0)
      const link = document.createElement('a')

      link.href = url
      link.download = ''
      link.rel = 'noopener'
      link.click()

      ui.notify(`Exporting ${entries.toLocaleString()} ${entries === 1 ? 'asset' : 'assets'} as ${format.toUpperCase()}${headers.get('x-phantom-redacted') === 'true' ? ', secrets masked' : ''}`)
    } catch (error) {
      ui.fail(error)
    } finally {
      busy.value = false
    }
  }

  async function importText(format: ImportFormat, content: string, dryRun: boolean, baseUrl: string | null): Promise<ImportResult | null> {
    if (!workspace.ready) return null

    try {
      return await assetsApi.importInventory({ format, content, dry_run: dryRun, base_url: baseUrl || undefined })
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  return { busy, canReveal, exportAs, importText, loadPolicy: () => redaction.ensure() }
}
