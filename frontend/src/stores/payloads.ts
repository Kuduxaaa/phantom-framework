/**
 * Payload library: the collections reachable from the active vault (its
 * own and the global ones), the open collection and its items.
 *
 * The backend owns every collection and item; this store mirrors what
 * the page shows and reloads on `payload.*` events, so changes made by
 * another window or an agent appear here. Items load page by page with
 * the backend's cursor.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { payloadsApi } from '@/api/resources'
import type { PayloadCollection, PayloadItem } from '@/api/payloadTypes'
import { useVaultsStore } from '@/stores/vaults'

const PAGE = 500
const RELOAD_LIMIT = 5000

export const usePayloadsStore = defineStore('payloads', () => {
  const vaults = useVaultsStore()

  const collections = ref<PayloadCollection[]>([])
  const loading = ref<boolean>(false)
  const loaded = ref<boolean>(false)
  const error = ref<string | null>(null)
  const showArchived = ref<boolean>(false)

  const activeId = ref<number | null>(null)
  const items = ref<PayloadItem[]>([])
  const start = ref<number>(0)
  const nextCursor = ref<string | null>(null)
  const itemsLoading = ref<boolean>(false)
  const itemsError = ref<string | null>(null)
  const search = ref<string>('')

  const vaultId = computed<number | null>(() => vaults.activeId)
  const active = computed<PayloadCollection | null>(() => collections.value.find((item) => item.id === activeId.value) ?? null)
  const own = computed(() => collections.value.filter((item) => item.scope === 'vault' && !item.builtin))
  const global = computed(() => collections.value.filter((item) => item.scope === 'global' && !item.builtin))
  const builtin = computed(() => collections.value.filter((item) => item.builtin))

  function requireVault(): number {
    if (vaultId.value === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    if (vaultId.value === null) {
      return
    }

    loading.value = true

    try {
      collections.value = await payloadsApi.collections(vaultId.value, { archived: showArchived.value ? 'include' : 'exclude', builtin: 'include' })
      error.value = null
      loaded.value = true

      if (activeId.value !== null && !active.value) {
        close()
      }
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      loading.value = false
    }
  }

  /**
   * Replace one collection in the list after a change the backend
   * returned.
   */
  function upsert(collection: PayloadCollection): void {
    const index = collections.value.findIndex((item) => item.id === collection.id)

    if (index >= 0) {
      collections.value.splice(index, 1, collection)
    } else {
      collections.value = [...collections.value, collection]
    }
  }

  function close(): void {
    activeId.value = null
    items.value = []
    start.value = 0
    nextCursor.value = null
    search.value = ''
  }

  async function open(id: number): Promise<void> {
    if (activeId.value === id) {
      return
    }

    close()
    activeId.value = id

    await reloadItems(PAGE)
  }

  /**
   * Load items from the top until `count` are loaded (or the end), so a
   * reload keeps what was already scrolled into view.
   */
  async function reloadItems(count = Math.max(items.value.length, PAGE)): Promise<void> {
    const collectionId = activeId.value

    if (collectionId === null || vaultId.value === null) {
      return
    }

    itemsLoading.value = true

    try {
      const loadedItems: PayloadItem[] = []

      let cursor: string | null = null
      let first = true

      while (first || (cursor && loadedItems.length < Math.min(count, RELOAD_LIMIT))) {
        const page = await payloadsApi.items(vaultId.value, collectionId, cursor, PAGE, search.value || null)

        if (first) {
          start.value = page.start
        }

        loadedItems.push(...page.items)
        cursor = page.next_cursor
        first = false
      }

      if (activeId.value === collectionId) {
        items.value = loadedItems
        nextCursor.value = cursor
        itemsError.value = null
      }
    } catch (failure) {
      itemsError.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      itemsLoading.value = false
    }
  }

  async function loadMore(): Promise<void> {
    if (!nextCursor.value || itemsLoading.value || activeId.value === null || vaultId.value === null) {
      return
    }

    itemsLoading.value = true

    try {
      const page = await payloadsApi.items(vaultId.value, activeId.value, nextCursor.value, PAGE, search.value || null)

      items.value = [...items.value, ...page.items]
      nextCursor.value = page.next_cursor
    } catch (failure) {
      itemsError.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      itemsLoading.value = false
    }
  }

  let pending: ReturnType<typeof setTimeout> | null = null

  function scheduleReload(items: boolean): void {
    if (pending) {
      clearTimeout(pending)
    }

    pending = setTimeout(() => {
      pending = null
      void load()

      if (items) {
        void reloadItems()
      }
    }, 150)
  }

  realtime.on('payload.collection.updated', () => scheduleReload(false))

  realtime.on('payload.items.updated', (message) => {
    const data = message.data as { collection_id?: number }

    scheduleReload(data.collection_id === activeId.value)
  })

  watch(vaultId, () => {
    close()
    collections.value = []
    loaded.value = false
    void load()
  })

  watch(showArchived, () => void load())

  let searchPending: ReturnType<typeof setTimeout> | null = null

  watch(search, () => {
    if (searchPending) {
      clearTimeout(searchPending)
    }

    searchPending = setTimeout(() => {
      searchPending = null
      void reloadItems(PAGE)
    }, 200)
  })

  return {
    collections, loading, loaded, error, showArchived, search,
    activeId, active, own, global, builtin, items, start, nextCursor, itemsLoading, itemsError, vaultId,
    requireVault, load, upsert, open, close, reloadItems, loadMore,
  }
})
