/**
 * Holds a live, growing list still so it can be read and clicked without
 * rows shifting underneath. While held, the view is the snapshot taken at
 * the moment it was paused; new items are counted but not shown until it
 * is resumed. The HTTP history uses it so capture during active work does
 * not reorder the table under the pointer.
 */

import { computed, ref, shallowRef, type ComputedRef, type Ref } from 'vue'

export interface LiveHold<T> {
  paused:  Ref<boolean>
  display: ComputedRef<T[]>
  held:    ComputedRef<number>
  pause:   () => void
  resume:  () => void
  toggle:  () => void
}

/**
 * Pause and resume a live list.
 *
 * @param source The live list, newest first.
 * @returns The current view, how many items arrived while paused, and the controls.
 */
export function useLiveHold<T extends { id: number }>(source: Ref<T[]> | ComputedRef<T[]>): LiveHold<T> {
  const paused = ref<boolean>(false)
  const frozen = shallowRef<T[]>([])

  function pause(): void {
    frozen.value = source.value.slice()
    paused.value = true
  }

  function resume(): void {
    paused.value = false
    frozen.value = []
  }

  function toggle(): void {
    if (paused.value) {
      resume()
    } else {
      pause()
    }
  }

  const display = computed<T[]>(() => (paused.value ? frozen.value : source.value))

  const frozenIds = computed<Set<number>>(() => new Set(frozen.value.map((item) => item.id)))

  const held = computed<number>(() => (paused.value ? source.value.reduce((count, item) => count + (frozenIds.value.has(item.id) ? 0 : 1), 0) : 0))

  return { paused, display, held, pause, resume, toggle }
}
