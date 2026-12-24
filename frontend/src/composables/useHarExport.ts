/**
 * Export the history as HAR under the export redaction policy.
 *
 * The backend refuses an export that is too large (422), needs a choice
 * (409) or is not allowed unmasked (403) before it streams anything, so
 * the export is first probed (status and headers only, body cancelled)
 * and the backend's message shown as a toast; only then the streamed
 * file is downloaded through a link. `review(reveal)` first shows the
 * credentials the export would carry (the layout's export review) and
 * runs the export only when the user confirms.
 */

import { computed, ref } from 'vue'
import { fetchText, probe } from '@/api/http'
import type { ExportReview } from '@/api/types'
import { useExportReviewStore } from '@/stores/exportReview'
import { useRedactionStore } from '@/stores/redaction'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { harExportUrl, harReviewUrl, type HarExportScope } from '@/utils/har'

export function useHarExport(scope: () => HarExportScope) {
  const redaction = useRedactionStore()
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const reviews = useExportReviewStore()
  const exporting = ref<boolean>(false)

  /**
   * Ask for the review of this export; the export runs on confirm.
   */
  function review(reveal: boolean, label: string): void {
    const selected = scope()

    reviews.request({
      description: `HAR of ${label}, ${reveal ? 'as recorded' : 'with credentials masked'}`,
      reveal,
      noun:        ['request', 'requests'],
      load:        async () => JSON.parse((await fetchText(harReviewUrl(selected))).text) as ExportReview,
      confirm:     () => void run(reveal),
    })
  }

  const canReveal = computed<boolean>(() => (redaction.policy?.export.mode ?? 'redact') !== 'redact')

  async function run(reveal: boolean): Promise<void> {
    if (!workspace.ready || exporting.value) {
      return
    }

    const url = harExportUrl(scope(), reveal)

    exporting.value = true

    try {
      const headers = await probe(url)
      const entries = Number(headers.get('x-phantom-entries') ?? 0)
      const masked = headers.get('x-phantom-redacted') === 'true'

      const link = document.createElement('a')

      link.href = url
      link.download = ''
      link.rel = 'noopener'
      link.click()

      ui.notify(`Exporting ${entries.toLocaleString()} ${entries === 1 ? 'request' : 'requests'} as HAR${masked ? ', secrets masked' : ''}`)
    } catch (error) {
      ui.fail(error)
    } finally {
      exporting.value = false
    }
  }

  return { exporting, canReveal, run, review, loadPolicy: () => redaction.ensure() }
}
