/**
 * The asset inventory of the active workspace (`docs/guides/assets.md`):
 * one filtered, sorted list read in cursor pages, the counts by type,
 * review and scope, and the asset open in the inspector. The backend
 * evaluates every filter; `asset.updated` and `asset.deleted` reload
 * what is shown.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { assetsApi } from '@/api/resources'
import type { AssetCounts, AssetDetail, AssetQuery, AssetReview, AssetSummary } from '@/api/assetTypes'
import { useWorkspaceStore } from './workspace'

const PAGE = 100

/**
 * The message of a failed load, shown in place of the list.
 */
function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export const useAssetsStore = defineStore('assets', () => {
  const workspace = useWorkspaceStore()

  const query = ref<AssetQuery>({ sort: 'last_seen' })
  const items = ref<AssetSummary[]>([])
  const total = ref<number>(0)
  const next = ref<string | null>(null)
  const counts = ref<AssetCounts | null>(null)
  const loading = ref<boolean>(false)
  const error = ref<string | null>(null)
  const openId = ref<number | null>(null)
  const detail = ref<AssetDetail | null>(null)

  let seq = 0

  async function load(): Promise<void> {
    const current = ++seq

    if (!workspace.ready) {
      items.value = []
      counts.value = null

      return
    }

    loading.value = true

    try {
      const [page, summary] = await Promise.all([assetsApi.list({ ...query.value, limit: PAGE }), assetsApi.counts()])

      if (current === seq) {
        items.value = page.items
        total.value = page.total
        next.value = page.next_cursor
        counts.value = summary
        error.value = null
      }
    } catch (failure) {
      if (current === seq) {
        error.value = reason(failure)
      }

      throw failure
    } finally {
      if (current === seq) {
        loading.value = false
      }
    }
  }

  async function loadMore(): Promise<void> {
    if (!workspace.ready || !next.value || loading.value) {
      return
    }

    loading.value = true

    try {
      const page = await assetsApi.list({ ...query.value, cursor: next.value, limit: PAGE })
      const known = new Set(items.value.map((item) => item.id))

      items.value.push(...page.items.filter((item) => !known.has(item.id)))
      next.value = page.next_cursor
    } finally {
      loading.value = false
    }
  }

  async function open(id: number | null): Promise<void> {
    openId.value = id
    detail.value = id === null || !workspace.ready ? null : await assetsApi.get(id)
  }

  async function review(ids: number[], decision: AssetReview): Promise<number> {
    if (!workspace.ready || !ids.length) {
      return 0
    }

    const result = await assetsApi.review(ids, decision)

    await load()

    if (openId.value !== null && ids.includes(openId.value)) {
      await open(openId.value)
    }

    return result.updated
  }

  async function setFields(id: number, fields: Record<string, string>): Promise<void> {
    if (!workspace.ready) {
      return
    }

    detail.value = await assetsApi.update(id, { custom_fields: fields })
  }

  async function setOwnership(id: number, ownership: { ownership: string; ownership_method: string | null; ownership_note: string | null }): Promise<void> {
    if (!workspace.ready) {
      return
    }

    detail.value = await assetsApi.update(id, ownership)
  }

  async function remove(id: number): Promise<void> {
    if (!workspace.ready) {
      return
    }

    await assetsApi.remove(id)

    if (openId.value === id) {
      openId.value = null
      detail.value = null
    }

    await load()
  }

  async function sync(): Promise<number> {
    if (!workspace.ready) {
      return 0
    }

    const result = await assetsApi.sync()

    await load()

    return result.created
  }

  function setQuery(next: AssetQuery): void {
    query.value = next
    void load()
  }

  let timer: number | undefined

  function later(): void {
    window.clearTimeout(timer)
    timer = window.setTimeout(() => {
      void load()

      if (openId.value !== null) {
        void open(openId.value).catch(() => undefined)
      }
    }, 400)
  }

  realtime.on('asset.updated', later)
  realtime.on('asset.deleted', later)

  watch(() => workspace.ready, () => {
    openId.value = null
    detail.value = null
    void load()
  })

  return { query, items, total, next, counts, loading, error, openId, detail, load, loadMore, open, review, setFields, setOwnership, remove, sync, setQuery }
})
