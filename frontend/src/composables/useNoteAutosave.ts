/**
 * Draft title and body of the open note, saved shortly after typing
 * stops. The draft adopts the stored note when it changes elsewhere (an
 * agent, another window, a restored revision) only while there are no
 * unsaved edits, so nothing typed is ever overwritten. Switching notes or
 * leaving the page saves pending edits first, and so does an agent
 * moving the window (`registerUnsaved`). Each save names the version it
 * started from; when the note changed elsewhere meanwhile the save is
 * refused and the editor asks: keep mine (saved as a new revision, theirs
 * stays in the history) or load theirs.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import type { Note } from '@/api/notesTypes'
import { ApiError } from '@/api/http'
import { useNotesStore } from '@/stores/notes'
import { registerUnsaved } from '@/utils/uiControl/unsaved'

const DELAY_MS = 700

export type SaveState = 'idle' | 'saving' | 'saved' | 'error' | 'conflict'

const NO_TITLE = 'Untitled'

/**
 * A note without a title of its own is stored as Untitled; its field is
 * empty, so what is typed there becomes the title.
 */
function shown(title: string): string {
  return title === NO_TITLE ? '' : title
}

export function useNoteAutosave() {
  const store = useNotesStore()

  const title = ref<string>('')
  const body = ref<string>('')
  const state = ref<SaveState>('idle')
  const savedAt = ref<number>(0)
  const synced = ref<{ id: number; title: string; body: string; updatedAt: string | null } | null>(null)
  const conflict = ref<{ actor: string | null } | null>(null)

  let timer: number | undefined

  const dirty = computed<boolean>(() => Boolean(synced.value && (title.value !== synced.value.title || body.value !== synced.value.body)))

  function adopt(note: Note | null): void {
    synced.value = note ? { id: note.id, title: shown(note.title), body: note.body, updatedAt: note.updated_at ?? null } : null
    conflict.value = null
    title.value = shown(note?.title ?? '')
    body.value = note?.body ?? ''
  }

  async function save(resolve = false): Promise<void> {
    window.clearTimeout(timer)

    const base = synced.value

    if (!base || !dirty.value || (conflict.value && !resolve)) {
      return
    }

    const next = { title: title.value.trim() || NO_TITLE, body: body.value }
    const current = resolve ? store.active?.updated_at ?? base.updatedAt : base.updatedAt

    state.value = 'saving'

    try {
      const saved = await store.update(base.id, { title: next.title, body: next.body, base_updated_at: current, resolve_conflict: resolve })

      if (synced.value?.id === base.id) {
        synced.value = { id: base.id, title: title.value, body: next.body, updatedAt: saved.updated_at ?? null }
      }

      conflict.value = null
      state.value = 'saved'
      savedAt.value = Date.now()
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 409 && (failure.details as { reason?: string } | null)?.reason === 'stale') {
        conflict.value = { actor: (failure.details as { actor?: string }).actor ?? null }
        state.value = 'conflict'
        await store.open(base.id)
      } else {
        state.value = 'error'
      }
    }
  }

  /**
   * Keep my edits over the version saved elsewhere; it stays in history.
   */
  async function keepMine(): Promise<void> {
    await save(true)
  }

  /**
   * Drop my unsaved edits and show the version saved elsewhere.
   */
  function loadTheirs(): void {
    adopt(store.active)
    state.value = 'idle'
  }

  /**
   * Save now (Ctrl/Cmd+S): pending edits are written at once, and with
   * nothing pending the state still confirms that the note is saved.
   */
  async function saveNow(): Promise<void> {
    if (dirty.value) {
      await save()
    } else if (synced.value) {
      state.value = 'saved'
      savedAt.value = Date.now()
    }
  }

  function schedule(): void {
    window.clearTimeout(timer)
    timer = window.setTimeout(() => void save(), DELAY_MS)
  }

  watch([title, body], () => {
    if (dirty.value) {
      state.value = 'idle'
      schedule()
    }
  })

  watch(() => store.active, async (note, previous) => {
    if (previous && note?.id !== previous.id && dirty.value) {
      await save()
    }

    if (!note || note.id !== synced.value?.id || !dirty.value) {
      adopt(note)
    }
  }, { immediate: true })

  const unregister = registerUnsaved(async () => {
    await save()

    return !dirty.value || state.value === 'saved'
  })

  onBeforeUnmount(() => {
    unregister()
    void save()
  })

  return { title, body, state, savedAt, dirty, conflict, save, saveNow, keepMine, loadTheirs }
}
