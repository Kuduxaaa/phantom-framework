/**
 * Run a scan again with the same settings. A scan that carried extra
 * headers asks first (`PRerunScanModal`): a token or cookie among them
 * may have expired since. So does one that found a menu it did not open:
 * the same settings would miss the same pages.
 */

import { useRouter } from 'vue-router'
import { t } from '@/i18n'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import type { ScanChanges } from '@/api/types'
import type { ScanRecord } from '@/types'

interface FoundMenu {
  path:    string
  choices: number
  opened:  boolean
}

/**
 * The extra headers a scan was given.
 */
export function headersOf(scan: ScanRecord): Record<string, string> {
  return (scan.config?.http?.headers as Record<string, string> | undefined) ?? {}
}

/**
 * The largest menu the scan found and left closed because it was told to.
 */
export function closedMenu(scan: ScanRecord): FoundMenu | null {
  const crawl = scan.config?.crawl as { menus?: boolean } | undefined
  const found = (scan.summary?.crawler as { menus?: FoundMenu[] } | undefined)?.menus ?? []

  return crawl?.menus ? null : [...found].sort((a, b) => b.choices - a.choices)[0] ?? null
}

/**
 * A page limit with room for the pages behind a menu, in whole hundreds.
 */
export function roomFor(scan: ScanRecord, menu: FoundMenu | null): number {
  const crawl = scan.config?.crawl as { max_pages?: number } | undefined
  const tried = (scan.summary?.crawler as { addresses_tried?: number } | undefined)?.addresses_tried ?? 0

  return Math.max(crawl?.max_pages ?? 100, menu ? Math.ceil((tried + menu.choices) / 100) * 100 : 0)
}

export function useScanRerun() {
  const scans = useScansStore()
  const ui = useUiStore()
  const router = useRouter()

  /**
   * Queue the scan again and open it.
   *
   * @param changes Settings to replace; the same ones without it.
   */
  async function start(id: number, changes?: ScanChanges): Promise<void> {
    const queued = await scans.rerun(id, changes)

    ui.notify(t('scans.rerun.queued'))
    await router.push(`/scans/${queued.id}`)
  }

  async function rerun(scan: ScanRecord): Promise<void> {
    if (Object.keys(headersOf(scan)).length || closedMenu(scan)) {
      ui.open('rerun', { scan })

      return
    }

    await start(scan.id)
  }

  return { rerun, start }
}
