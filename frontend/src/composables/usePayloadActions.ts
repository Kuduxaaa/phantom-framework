/**
 * Changes to payload collections and items, with feedback.
 *
 * Every change goes to the backend first; the store is updated from what
 * the backend returns (and again by the realtime event). Failures are
 * shown as toasts and reported as `false` / `null`.
 */

import { useLocalStorage } from '@vueuse/core'
import { payloadsApi } from '@/api/resources'
import type {
  DuplicateTarget,
  PayloadAppendInput,
  PayloadCollection,
  PayloadCollectionInput,
  PayloadNormalizeInput,
  PayloadSelection,
} from '@/api/payloadTypes'
import { usePayloadsStore } from '@/stores/payloads'
import { useUiStore } from '@/stores/ui'

const TARGET_LABELS: Record<DuplicateTarget, string> = {
  same:   'next to the original',
  vault:  'here',
  global: 'into the global library',
}

/**
 * Collection and item actions bound to the active vault.
 */
export function usePayloadActions() {
  const store = usePayloadsStore()
  const ui = useUiStore()

  const recent = useLocalStorage<number[]>('phantom.payloads.recent', [])

  function remember(id: number): void {
    recent.value = [id, ...recent.value.filter((item) => item !== id)].slice(0, 5)
  }

  async function attempt<T>(action: () => Promise<T>, message?: (result: T) => string): Promise<T | null> {
    try {
      const result = await action()

      if (message) {
        ui.notify(message(result))
      }

      return result
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  async function create(input: PayloadCollectionInput, global = false): Promise<PayloadCollection | null> {
    const created = await attempt(
      () => (global ? payloadsApi.createGlobal(input) : payloadsApi.create(store.requireVault(), input)),
      (collection) => `Created ${collection.name}`,
    )

    if (created) {
      store.upsert(created)
      remember(created.id)
    }

    return created
  }

  async function update(id: number, input: PayloadCollectionInput): Promise<boolean> {
    const updated = await attempt(() => payloadsApi.update(store.requireVault(), id, input))

    if (updated) {
      store.upsert(updated)
    }

    return Boolean(updated)
  }

  async function duplicate(collection: PayloadCollection, target: DuplicateTarget): Promise<void> {
    const copy = await attempt(
      () => payloadsApi.duplicate(store.requireVault(), collection.id, target),
      (result) => `Copied ${TARGET_LABELS[target]} as ${result.name}`,
    )

    if (copy) {
      store.upsert(copy)
      await store.open(copy.id)
    }
  }

  async function archive(collection: PayloadCollection, archived: boolean): Promise<void> {
    const vaultId = store.requireVault()
    const result = await attempt(
      () => (archived ? payloadsApi.archive(vaultId, collection.id) : payloadsApi.restore(vaultId, collection.id)),
      () => (archived ? `Archived ${collection.name}` : `Restored ${collection.name}`),
    )

    if (result) {
      await store.load()
    }
  }

  async function remove(collection: PayloadCollection): Promise<void> {
    const done = await attempt(() => payloadsApi.remove(store.requireVault(), collection.id).then(() => true), () => `Deleted ${collection.name}`)

    if (done) {
      store.collections = store.collections.filter((item) => item.id !== collection.id)
      store.close()
    }
  }

  async function append(id: number, input: PayloadAppendInput, message = true): Promise<boolean> {
    const change = await attempt(
      () => payloadsApi.append(store.requireVault(), id, input),
      message ? (result) => `Added ${result.affected.toLocaleString()} to ${result.collection.name}` : undefined,
    )

    if (change) {
      store.upsert(change.collection)
      remember(id)

      if (store.activeId === id) {
        await store.reloadItems(store.items.length + change.affected)
      }
    }

    return Boolean(change)
  }

  async function editItem(id: number, itemId: number, value: string): Promise<boolean> {
    const item = await attempt(() => payloadsApi.editItem(store.requireVault(), id, itemId, value))

    if (item) {
      store.items = store.items.map((existing) => (existing.id === item.id ? item : existing))
    }

    return Boolean(item)
  }

  async function removeItems(id: number, selection: PayloadSelection): Promise<boolean> {
    const change = await attempt(
      () => payloadsApi.removeItems(store.requireVault(), id, selection),
      (result) => `Deleted ${result.affected.toLocaleString()} ${result.affected === 1 ? 'item' : 'items'}`,
    )

    if (change) {
      store.upsert(change.collection)
      await store.reloadItems()
    }

    return Boolean(change)
  }

  async function normalize(id: number, input: PayloadNormalizeInput): Promise<void> {
    const change = await attempt(
      () => payloadsApi.normalize(store.requireVault(), id, input),
      (result) => (result.affected ? `Changed ${result.affected.toLocaleString()} items` : 'Nothing to change'),
    )

    if (change) {
      store.upsert(change.collection)
      await store.reloadItems()
    }
  }

  return { recent, remember, create, update, duplicate, archive, remove, append, editItem, removeItems, normalize }
}
