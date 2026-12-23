/**
 * Unsaved work of this window, so an agent's navigation never discards
 * it (`docs/agents/ui-control.md`, "Unsaved work"). Editors with
 * autosave (the open note, the report section being written) register
 * a flush that saves pending edits and answers whether nothing is left
 * unsaved; before an agent moves the window, every flush runs. So it
 * does when the page is reloaded, closed or put in the background.
 */

import { setLeaving } from '@/api/http'

export type Flush = () => Promise<boolean>

const flushes = new Set<Flush>()

/**
 * Register a flush while an editor is open; returns the unregister.
 */
export function registerUnsaved(flush: Flush): () => void {
  flushes.add(flush)

  return () => flushes.delete(flush)
}

/**
 * Save every pending edit.
 *
 * Returns:
 *   True when nothing is left unsaved (a failed save keeps it unsaved).
 */
export async function flushUnsaved(): Promise<boolean> {
  const results = await Promise.all([...flushes].map((flush) => flush().catch(() => false)))

  return results.every(Boolean)
}

/**
 * Save pending edits when the page goes away: a reload within the
 * autosave delay used to lose the last words. Returns the unregister.
 */
export function flushOnLeave(): () => void {
  const leave = (): void => {
    if (document.visibilityState === 'hidden') {
      hide()
    }
  }

  const hide = (): void => {
    setLeaving(true)
    void flushUnsaved()
    setLeaving(false)
  }

  window.addEventListener('pagehide', hide)
  document.addEventListener('visibilitychange', leave)

  return () => {
    window.removeEventListener('pagehide', hide)
    document.removeEventListener('visibilitychange', leave)
  }
}
