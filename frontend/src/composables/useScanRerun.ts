/**
 * Run a scan again with the same settings. A scan that carried extra
 * headers asks first (`PRerunScanModal`): a token or cookie among them
 * may have expired since.
 */

import { useRouter } from 'vue-router'
import { t } from '@/i18n'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import type { ScanRecord } from '@/types'

/**
 * The extra headers a scan was given.
 */
export function headersOf(scan: ScanRecord): Record<string, string> {
  return (scan.config?.http?.headers as Record<string, string> | undefined) ?? {}
}

export function useScanRerun() {
  const scans = useScansStore()
  const ui = useUiStore()
  const router = useRouter()

  /**
   * Queue the scan again and open it.
   *
   * @param headers Replaces the headers of the scan; the same ones without it.
   */
  async function start(id: number, headers?: Record<string, string>): Promise<void> {
    const queued = await scans.rerun(id, headers)

    ui.notify(t('scans.rerun.queued'))
    await router.push(`/scans/${queued.id}`)
  }

  async function rerun(scan: ScanRecord): Promise<void> {
    if (Object.keys(headersOf(scan)).length) {
      ui.open('rerun', { scan })

      return
    }

    await start(scan.id)
  }

  return { rerun, start }
}
