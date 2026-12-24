/**
 * The evidence requests of a finding section, looked up in HTTP history
 * by id so the card can name them (method, host, path, status). A
 * deleted request stays in the list, marked missing; validation flags
 * it too.
 */

import { ref, watch, type Ref } from 'vue'
import { ApiError } from '@/api/http'
import type { FlowSummary } from '@/api/proxyTypes'
import { proxyApi } from '@/api/resources'

export interface EvidenceRequest {
  id:     number
  flow:   FlowSummary | null
  exists: boolean
}

export function useEvidenceRequests(ids: Ref<number[]>) {
  const items = ref<EvidenceRequest[]>([])
  const loading = ref<boolean>(false)
  const cache = new Map<number, EvidenceRequest>()

  async function lookup(id: number): Promise<EvidenceRequest> {
    const known = cache.get(id)

    if (known) {
      return known
    }

    try {
      const flow = await proxyApi.flow(id)
      const entry = { id, flow, exists: true }

      cache.set(id, entry)

      return entry
    } catch (failure) {
      const missing = failure instanceof ApiError && failure.status === 404

      return { id, flow: null, exists: !missing }
    }
  }

  watch(ids, async (list) => {
    loading.value = list.length > 0

    const found = await Promise.all(list.map(lookup))

    if (ids.value === list) {
      items.value = found
      loading.value = false
    }
  }, { immediate: true })

  return { items, loading }
}
