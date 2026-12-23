/**
 * Research notes of the active vault: the filtered list (summaries,
 * paged with the backend's cursor), the templates and the open note.
 *
 * The backend owns every note. Changes made here go through the API and
 * the returned note replaces the local copy; `note.updated` and
 * `note.deleted` keep the list current for changes from another window
 * or an agent, and reload the open note when someone else changed it.
 */

import { defineStore } from 'pinia'
import { computed, reactive, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { notesApi } from '@/api/resources'
import type { Note, NoteInput, NoteListQuery, NoteSummary, NoteTemplate, NoteTemplateName } from '@/api/notesTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { duplicateInput } from '@/utils/notes/listView'

const LOCAL_ECHO_MS = 3000

export type FolderFilter = number | 'all' | 'unfiled'

export interface NoteFilter {
  search:    string
  folder:    FolderFilter
  tags:      number[]
  template:  NoteTemplateName | null
  pinned:    boolean
  archived:  boolean
  openTasks: boolean
  agent:     boolean
}

export const useNotesStore = defineStore('notes', () => {
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const notes = ref<NoteSummary[]>([])
  const cursor = ref<string | null>(null)
  const loading = ref<boolean>(false)
  const error = ref<string | null>(null)
  const templates = ref<NoteTemplate[]>([])
  const active = ref<Note | null>(null)
  const lastLocalSave = ref<number>(0)
  const filter = reactive<NoteFilter>({
    search: '', folder: 'all', tags: [], template: null, pinned: false, archived: false, openTasks: false, agent: false,
  })

  const pinned = computed(() => notes.value.filter((note) => note.pinned))

  function vaultId(): number {
    if (vaults.activeId === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaults.activeId
  }

  function query(): NoteListQuery {
    return {
      search:     filter.search.trim() || undefined,
      folder_id:  typeof filter.folder === 'number' ? filter.folder : undefined,
      unfiled:    filter.folder === 'unfiled' || undefined,
      tag:        filter.tags.length ? [...filter.tags] : undefined,
      template:   filter.template ?? undefined,
      pinned:     filter.pinned || undefined,
      archived:   filter.archived || undefined,
      open_tasks: filter.openTasks || undefined,
      actor:      filter.agent ? 'agent' : undefined,
      limit:      100,
    }
  }

  async function load(more = false): Promise<void> {
    if (vaults.activeId === null) {
      notes.value = []

      return
    }

    loading.value = true

    try {
      const page = await notesApi.list(vaults.activeId, { ...query(), cursor: more ? cursor.value ?? undefined : undefined })

      notes.value = more ? [...notes.value, ...page.items] : page.items
      cursor.value = page.next_cursor
      error.value = null
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      loading.value = false
    }
  }

  async function loadTemplates(): Promise<void> {
    if (vaults.activeId !== null && !templates.value.length) {
      templates.value = await notesApi.templates(vaults.activeId).catch(() => [])
    }
  }

  function upsert(summary: NoteSummary): void {
    const index = notes.value.findIndex((note) => note.id === summary.id)

    if (index >= 0) {
      notes.value.splice(index, 1, { ...notes.value[index]!, ...summary })
    } else if (!summary.archived_at === !filter.archived) {
      notes.value = [summary, ...notes.value]
    }
  }

  function accept(note: Note): Note {
    upsert(note)

    if (active.value?.id === note.id) {
      active.value = note
    }

    return note
  }

  async function open(id: number | null): Promise<void> {
    if (id === null) {
      active.value = null

      return
    }

    try {
      active.value = await notesApi.get(vaultId(), id)
    } catch (failure) {
      active.value = null
      ui.fail(failure)
    }
  }

  async function create(input: NoteInput & { template?: NoteTemplateName | null } = {}): Promise<Note | null> {
    try {
      const folder = typeof filter.folder === 'number' ? filter.folder : null
      const note = await notesApi.create(vaultId(), { folder_id: folder, ...input })

      upsert(note)
      active.value = note

      return note
    } catch (failure) {
      ui.fail(failure)

      return null
    }
  }

  async function update(id: number, input: NoteInput): Promise<Note> {
    lastLocalSave.value = Date.now()

    const note = await notesApi.update(vaultId(), id, input)

    lastLocalSave.value = Date.now()

    return accept(note)
  }

  async function setArchived(id: number, archived: boolean): Promise<void> {
    try {
      const note = await (archived ? notesApi.archive(vaultId(), id) : notesApi.restore(vaultId(), id))

      accept(note)
      notes.value = notes.value.filter((item) => item.id !== id || !item.archived_at === !filter.archived)
      ui.notify(archived ? `Archived ${note.title}` : `Restored ${note.title}`)
    } catch (failure) {
      ui.fail(failure)
    }
  }

  async function remove(id: number): Promise<void> {
    try {
      await notesApi.remove(vaultId(), id)
      forget(id)
      ui.notify('Note deleted')
    } catch (failure) {
      ui.fail(failure)
    }
  }

  /**
   * Copy a note (body, folder, template, tags) as "<title> (copy)" and
   * open the copy.
   */
  async function duplicate(id: number): Promise<void> {
    try {
      const copy = await notesApi.create(vaultId(), duplicateInput(await notesApi.get(vaultId(), id)))

      upsert(copy)
      active.value = copy
      ui.notify(`Duplicated as ${copy.title}`)
    } catch (failure) {
      ui.fail(failure)
    }
  }

  /**
   * Change a note from the list (rename, pin, move); failures toast.
   */
  async function change(id: number, input: NoteInput, message?: string): Promise<boolean> {
    try {
      await update(id, input)

      if (message) {
        ui.notify(message)
      }

      return true
    } catch (failure) {
      ui.fail(failure)

      return false
    }
  }

  function forget(id: number): void {
    notes.value = notes.value.filter((note) => note.id !== id)

    if (active.value?.id === id) {
      active.value = null
    }
  }

  realtime.on('note.updated', (message) => {
    const data = message.data as { action: string; note: NoteSummary }

    upsert(data.note)

    const ownEcho = Date.now() - lastLocalSave.value < LOCAL_ECHO_MS && data.action === 'updated'

    if (active.value?.id === data.note.id && active.value.updated_at !== data.note.updated_at && !ownEcho) {
      void open(data.note.id)
    }
  })

  realtime.on('note.deleted', (message) => forget((message.data as { id: number }).id))

  watch(() => vaults.activeId, () => {
    active.value = null
    templates.value = []
    void load()
  })

  watch(() => [filter.search, filter.folder, filter.tags.join(','), filter.template, filter.pinned, filter.archived, filter.openTasks, filter.agent], () => void load())

  return { notes, pinned, cursor, loading, error, templates, active, filter, load, loadTemplates, open, create, update, change, duplicate, setArchived, remove, upsert }
})
