/**
 * Draft autosave of the Repeater: an edit is kept locally at once and
 * saved to the backend shortly after typing stops. `state` says whether
 * the active draft is being saved, saved or failed to save; `flush`
 * saves a pending edit now (before sending, closing or switching).
 */

import { computed, ref } from 'vue'
import { repeaterApi } from '@/api/resources'
import { useRepeaterStore } from '@/stores/repeater'
import { registerUnsaved } from '@/utils/uiControl/unsaved'

export type DraftState = 'idle' | 'saving' | 'saved' | 'error'

const SAVE_DELAY_MS = 600

const states = ref<Record<number, DraftState>>({})
const timers = new Map<number, number>()

let registered = false

export function useRepeaterDraft() {
  const store = useRepeaterStore()

  const state = computed<DraftState>(() => (store.activeId === null ? 'idle' : states.value[store.activeId] ?? 'idle'))

  function setState(id: number, value: DraftState): void {
    states.value = { ...states.value, [id]: value }
  }

  /**
   * Save a tab's local draft now, if it has an unsaved edit.
   */
  async function flush(id: number): Promise<void> {
    const timer = timers.get(id)

    if (timer !== undefined) {
      window.clearTimeout(timer)
      timers.delete(id)
    }

    const detail = store.details[id]

    if (!detail || !store.dirty[id]) {
      return
    }

    const raw = detail.raw

    setState(id, 'saving')

    try {
      const saved = await repeaterApi.update(store.requireVault(), id, { raw })
      const current = store.details[id]

      store.details = { ...store.details, [id]: { ...saved, raw: current?.raw ?? saved.raw } }
      store.dirty = { ...store.dirty, [id]: current?.raw !== raw }
      store.upsert(saved)
      setState(id, 'saved')
    } catch {
      setState(id, 'error')
    }
  }

  /**
   * Save every pending draft, before the page or the window moves on.
   */
  async function flushAll(): Promise<boolean> {
    const pending = [...timers.keys()]

    await Promise.all(pending.map(flush))

    return pending.every((id) => !store.dirty[id])
  }

  if (!registered) {
    registered = true
    registerUnsaved(flushAll)
  }

  /**
   * Record an edit of the active draft and schedule its save.
   */
  function edit(raw: string): void {
    const id = store.activeId
    const detail = id === null ? undefined : store.details[id]

    if (id === null || !detail || detail.raw === raw) {
      return
    }

    store.details = { ...store.details, [id]: { ...detail, raw } }
    store.dirty = { ...store.dirty, [id]: true }

    const timer = timers.get(id)

    if (timer !== undefined) {
      window.clearTimeout(timer)
    }

    timers.set(id, window.setTimeout(() => void flush(id), SAVE_DELAY_MS))
  }

  /**
   * Forget a pending save after the send already stored the draft.
   */
  function settle(id: number): void {
    const timer = timers.get(id)

    if (timer !== undefined) {
      window.clearTimeout(timer)
      timers.delete(id)
    }

    store.dirty = { ...store.dirty, [id]: false }
    setState(id, 'saved')
  }

  return { state, edit, flush, settle }
}
