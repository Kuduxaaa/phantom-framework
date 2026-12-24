/**
 * Note folders of the active workspace. The backend owns them; this store
 * mirrors the list and reloads on `note.folder.updated`, so changes from
 * another window or an agent show at once.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { notesApi } from '@/api/resources'
import type { NoteFolder } from '@/api/notesTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { folderTree } from '@/utils/notes/folders'

export const useNoteFoldersStore = defineStore('noteFolders', () => {
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const folders = ref<NoteFolder[]>([])
  const collapsed = ref<Set<number>>(new Set())

  const tree = computed(() => folderTree(folders.value))

  async function load(): Promise<void> {
    if (!workspace.ready) {
      folders.value = []

      return
    }

    try {
      folders.value = await notesApi.folders()
    } catch (error) {
      ui.fail(error)
    }
  }

  async function run<T>(action: () => Promise<T>, message?: string): Promise<T | null> {
    try {
      const result = await action()

      await load()

      if (message) {
        ui.notify(message)
      }

      return result
    } catch (error) {
      ui.fail(error)

      return null
    }
  }

  function create(name: string, parentId: number | null): Promise<NoteFolder | null> {
    return run(() => notesApi.createFolder({ name, parent_id: parentId }), `Folder ${name} created`)
  }

  function rename(id: number, name: string): Promise<NoteFolder | null> {
    return run(() => notesApi.updateFolder(id, { name }))
  }

  function move(id: number, parentId: number | null): Promise<NoteFolder | null> {
    return run(() => notesApi.updateFolder(id, { parent_id: parentId }), 'Folder moved')
  }

  function remove(id: number): Promise<unknown> {
    const name = folders.value.find((folder) => folder.id === id)?.name ?? 'Folder'

    return run(() => notesApi.removeFolder(id), `${name} deleted; its notes moved up`)
  }

  function toggle(id: number): void {
    const next = new Set(collapsed.value)

    if (next.has(id)) {
      next.delete(id)
    } else {
      next.add(id)
    }

    collapsed.value = next
  }

  realtime.on('note.folder.updated', () => void load())

  watch(() => workspace.ready, () => {
    collapsed.value = new Set()
    void load()
  })

  return { folders, tree, collapsed, load, create, rename, move, remove, toggle }
})
