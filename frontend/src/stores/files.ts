/**
 * The File Explorer of the active vault: which place is shown (a folder
 * of the tree Notes shares, or All, Pinned, Recent, Unfiled, Archived,
 * Trash), the search, sort and view, the listed files, the selection
 * and the open file. The backend owns the files; `file.updated` and
 * `file.deleted` on the vault's channel refresh what is shown, so
 * changes from another window or an agent appear at once.
 */

import { useLocalStorage } from '@vueuse/core'
import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { filesApi } from '@/api/resources'
import type { FileSort, FileUpdate, VaultFile } from '@/api/fileTypes'
import { placeQuery, type FilePlace } from '@/utils/files/places'
import { t, tn } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

export type { FilePlace }

const REFRESH_MS = 250

export const useFilesStore = defineStore('files', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const place = ref<FilePlace>('all')
  const search = ref<string>('')
  const sort = useLocalStorage<FileSort>('phantom.files.sort', 'name')
  const order = useLocalStorage<'asc' | 'desc'>('phantom.files.order', 'asc')
  const view = useLocalStorage<'list' | 'grid'>('phantom.files.view', 'list')

  const items = ref<VaultFile[]>([])
  const total = ref<number>(0)
  const loading = ref<boolean>(false)
  const error = ref<string | null>(null)
  const loaded = ref<boolean>(false)
  const selected = ref<Set<number>>(new Set())
  const activeId = ref<number | null>(null)
  const active = ref<VaultFile | null>(null)
  const uploading = ref<number>(0)
  const evidencePick = ref<number | null>(null)

  let ticket = 0
  let timer: ReturnType<typeof setTimeout> | undefined

  const vaultId = computed<number | null>(() => vaults.activeId)
  const selection = computed<VaultFile[]>(() => items.value.filter((item) => selected.value.has(item.id)))
  const folderId = computed<number | null>(() => (typeof place.value === 'number' ? place.value : null))

  function vault(): number {
    if (vaultId.value === null) {
      throw new Error(t('files.errors.noVault'))
    }

    return vaultId.value
  }

  async function load(): Promise<void> {
    const mine = ++ticket

    if (vaultId.value === null) {
      items.value = []
      total.value = 0
      loaded.value = true

      return
    }

    loading.value = true

    try {
      const page = await filesApi.list(vaultId.value, placeQuery(place.value, search.value, sort.value, order.value))

      if (mine === ticket) {
        items.value = page.items
        total.value = page.total
        selected.value = new Set([...selected.value].filter((id) => page.items.some((item) => item.id === id)))
        error.value = null
      }
    } catch (failure) {
      if (mine === ticket) {
        error.value = failure instanceof Error ? failure.message : String(failure)
      }

      ui.fail(failure)
    } finally {
      if (mine === ticket) {
        loading.value = false
        loaded.value = true
      }
    }
  }

  function later(): void {
    clearTimeout(timer)
    timer = setTimeout(() => void load(), REFRESH_MS)
  }

  async function open(id: number | null): Promise<void> {
    activeId.value = id

    if (id === null) {
      active.value = null

      return
    }

    active.value = items.value.find((item) => item.id === id) ?? null

    if (vaultId.value === null) {
      return
    }

    try {
      const file = await filesApi.get(vault(), id)

      if (activeId.value === id) {
        active.value = file
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  function show(next: FilePlace): void {
    place.value = next
    selected.value = new Set()
    void open(null)
  }

  function toggle(id: number, extend = false): void {
    const next = extend ? new Set(selected.value) : new Set<number>()

    if (selected.value.has(id) && extend) {
      next.delete(id)
    } else {
      next.add(id)
    }

    selected.value = next
  }

  function selectAll(): void {
    selected.value = new Set(items.value.map((item) => item.id))
  }

  /**
   * Run a change, refresh the list and the open file, and say what happened.
   */
  async function change<T>(action: () => Promise<T>, message?: string): Promise<T | null> {
    try {
      const result = await action()

      await load()

      if (activeId.value !== null) {
        const fresh = items.value.find((item) => item.id === activeId.value)

        active.value = fresh ?? (await filesApi.get(vault(), activeId.value).catch(() => null))
      }

      if (message) {
        ui.notify(message)
      }

      return result
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  async function upload(files: File[], folder: number | null = folderId.value): Promise<void> {
    const target = vault()

    uploading.value += files.length

    try {
      for (const file of files) {
        await filesApi.upload(target, file, file.name, folder).catch(ui.fail)
        uploading.value--
      }
    } finally {
      uploading.value = 0
      await load()
    }

    ui.notify(tn('files.done.uploaded', files.length))
  }

  function create(name: string): Promise<VaultFile | null> {
    return change(() => filesApi.create(vault(), { name, folder_id: folderId.value, text: '' }), t('files.done.created', { name }))
  }

  function update(id: number, input: FileUpdate, message?: string): Promise<VaultFile | null> {
    return change(() => filesApi.update(vault(), id, input), message)
  }

  function move(ids: number[], folder: number | null): Promise<unknown> {
    return change(() => Promise.all(ids.map((id) => filesApi.update(vault(), id, { folder_id: folder }))), tn('files.done.moved', ids.length))
  }

  function duplicate(id: number): Promise<VaultFile | null> {
    return change(() => filesApi.duplicate(vault(), id), t('files.done.duplicated'))
  }

  /**
   * Copy a text file with credentials masked; the original is unchanged.
   */
  async function redactedCopy(id: number): Promise<VaultFile | null> {
    const result = await change(() => filesApi.redactedCopy(vault(), id))

    if (result) {
      ui.notify(result.changed ? t('files.done.redacted', { name: result.file.name }) : t('files.done.redactedClean', { name: result.file.name }))
    }

    return result?.file ?? null
  }

  function archive(ids: number[], value: boolean): Promise<unknown> {
    return change(
      () => Promise.all(ids.map((id) => (value ? filesApi.archive(vault(), id) : filesApi.unarchive(vault(), id)))),
      value ? tn('files.done.archived', ids.length) : tn('files.done.unarchived', ids.length),
    )
  }

  function trash(ids: number[]): Promise<unknown> {
    if (activeId.value !== null && ids.includes(activeId.value)) {
      void open(null)
    }

    return change(() => Promise.all(ids.map((id) => filesApi.trash(vault(), id))), tn('files.done.trashed', ids.length))
  }

  function restore(ids: number[]): Promise<unknown> {
    return change(() => Promise.all(ids.map((id) => filesApi.restore(vault(), id))), tn('files.done.restored', ids.length))
  }

  function purge(ids: number[]): Promise<unknown> {
    if (activeId.value !== null && ids.includes(activeId.value)) {
      void open(null)
    }

    return change(() => Promise.all(ids.map((id) => filesApi.purge(vault(), id))), tn('files.done.purged', ids.length))
  }

  function emptyTrash(): Promise<unknown> {
    void open(null)

    return change(() => filesApi.emptyTrash(vault()), t('files.done.emptied'))
  }

  /**
   * Take a file the open view already holds in its new state (after a save).
   */
  function replace(file: VaultFile): void {
    items.value = items.value.map((item) => (item.id === file.id ? file : item))

    if (activeId.value === file.id) {
      active.value = file
    }
  }

  /**
   * Show the open file as changed elsewhere. A change that came through
   * its note carries only id and version, so the file is read again.
   */
  async function refreshActive(file: Partial<VaultFile> & { id: number; vault_id: number }): Promise<void> {
    if ('name' in file) {
      active.value = file as VaultFile

      return
    }

    const fresh = await filesApi.get(file.vault_id, file.id).catch(() => null)

    if (fresh && activeId.value === fresh.id) {
      active.value = fresh
    }
  }

  realtime.on('file.updated', (message) => {
    const data = message.data as { file?: VaultFile } | undefined

    if (data?.file && data.file.vault_id === vaultId.value) {
      if (activeId.value === data.file.id) {
        void refreshActive(data.file)
      }

      later()
    }
  })

  realtime.on('file.deleted', (message) => {
    const data = message.data as { id?: number; vault_id?: number } | undefined

    if (data?.vault_id === vaultId.value) {
      if (data.id === activeId.value) {
        void open(null)
      }

      later()
    }
  })

  realtime.on('reconnected', () => loaded.value && later())

  watch(vaultId, (_next, previous) => {
    if (previous !== null) {
      place.value = 'all'
      selected.value = new Set()
      void open(null)
    }

    void load()
  })

  /**
   * Open a file with its inspector asking where to attach it as evidence.
   */
  async function pickEvidence(id: number): Promise<void> {
    await open(id)
    evidencePick.value = id
  }

  watch([place, sort, order], () => void load())
  watch(search, later)

  return {
    error,
    place, search, sort, order, view, items, total, loading, loaded, selected, activeId, active, uploading, evidencePick,
    selection, folderId,
    load, open, show, toggle, selectAll, upload, create, update, move, duplicate, redactedCopy, archive, trash, restore, purge, emptyTrash, replace,
    pickEvidence,
  }
})
