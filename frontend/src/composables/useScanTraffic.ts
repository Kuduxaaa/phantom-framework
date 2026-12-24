/**
 * What the scan on the page has sent and found: read when it opens and
 * after a reconnect, then kept current by `scan.traffic`.
 */

import { onScopeDispose, ref, shallowRef, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { scansApi } from '@/api/resources'
import type { ScanTraffic, ScanTrafficEvent } from '@/api/trafficTypes'
import { useVaultsStore } from '@/stores/vaults'
import type { ScanRecord } from '@/types'
import { mergeTraffic } from '@/utils/scanSite'

const nothing = (): ScanTraffic => ({ sent: 0, requests: [], pages: [] })

export function useScanTraffic(scan: () => ScanRecord) {
  const vaults = useVaultsStore()

  const data = shallowRef<ScanTraffic>(nothing())
  const failed = ref<boolean>(false)

  async function load(): Promise<void> {
    const vaultId = vaults.activeId
    const id = scan().id

    if (vaultId === null) {
      return
    }

    try {
      const found = await scansApi.traffic(vaultId, id)

      if (id === scan().id) {
        data.value = mergeTraffic(data.value, found)
        failed.value = false
      }
    } catch {
      failed.value = id === scan().id
    }
  }

  const stops = [
    realtime.on('scan.traffic', (message) => {
      const news = message.data as ScanTrafficEvent

      if (news.scan_id === scan().id) {
        data.value = mergeTraffic(data.value, news)
      }
    }),
    realtime.on('reconnected', () => void load()),
  ]

  onScopeDispose(() => stops.forEach((stop) => stop()))

  watch(() => [scan().id, vaults.activeId], () => {
    data.value = nothing()
    failed.value = false
    void load()
  }, { immediate: true })

  return { data, failed }
}
