/**
 * The endpoints known for a target, read page by page from the asset
 * inventory, and again once the inventory has read what was captured since
 * (nothing else does after a scan, so a scanned target would look empty).
 */

import { computed, ref, watch, type Ref } from 'vue'
import type { AssetSummary } from '@/api/assetTypes'
import { assetsApi } from '@/api/resources'
import { useScansStore } from '@/stores/scans'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Target } from '@/types'
import { surfaceOf, targetHost } from '@/utils/targetSurface'

const PAGE = 200
const PAGES = 10

export function useTargetSurface(target: Ref<Target>) {
  const workspace = useWorkspaceStore()
  const scans = useScansStore()

  const assets = ref<AssetSummary[]>([])
  const state = ref<'loading' | 'ready' | 'failed'>('loading')
  const cut = ref<boolean>(false)

  const origins = computed(() => surfaceOf(assets.value, target.value.identifier))
  const total = computed<number>(() => origins.value.reduce((sum, entry) => sum + entry.endpoints.length, 0))

  let run = 0

  async function load(): Promise<void> {
    const mine = ++run

    if (!workspace.ready) {
      return
    }

    const found: AssetSummary[] = []
    let cursor: string | undefined

    try {
      for (let page = 0; page < PAGES; page += 1) {
        const answer = await assetsApi.list({ type: ['endpoint'], search: targetHost(target.value.identifier), sort: 'value', limit: PAGE, cursor })

        if (mine !== run) {
          return
        }

        found.push(...answer.items)
        cursor = answer.next_cursor ?? undefined

        if (!cursor) {
          break
        }
      }

      assets.value = found
      cut.value = cursor !== undefined
      state.value = 'ready'
    } catch {
      if (mine === run) {
        state.value = assets.value.length ? 'ready' : 'failed'
      }
    }
  }

  async function refresh(): Promise<void> {
    const asked = target.value.id

    await load()

    try {
      const synced = await assetsApi.sync()

      if (asked === target.value.id && synced.flows_read) {
        await load()
      }
    } catch {
      return
    }
  }

  watch(() => [target.value.id, scans.items.filter((scan) => scan.target_id === target.value.id && scan.completed_at).length], () => void refresh(), { immediate: true })

  return { origins, total, state, cut, load }
}
