/**
 * How much room the window has, shared by the shell and the pages.
 *
 * Below `compact` the agent panel slides over the page instead of
 * narrowing it. Below `narrow` the sidebar leaves
 * the row and opens as a drawer from the page's top bar, so the page
 * has the whole width. Below `phone` the pages stack their own panes
 * (list over detail) instead of setting them side by side. From `wide`
 * up a page has room for its list, its content and a detail panel.
 */

import { useMediaQuery } from '@vueuse/core'
import type { Ref } from 'vue'

export const WIDE_FROM = 1600
export const COMPACT_BELOW = 1100
export const NARROW_BELOW = 900
export const PHONE_BELOW = 640

interface Viewport {
  wide:    Ref<boolean>
  compact: Ref<boolean>
  narrow:  Ref<boolean>
  phone:   Ref<boolean>
}

let viewport: Viewport | null = null

/**
 * The shared breakpoints, created once.
 */
export function useViewport(): Viewport {
  viewport ??= {
    wide:    useMediaQuery(`(min-width: ${WIDE_FROM}px)`),
    compact: useMediaQuery(`(max-width: ${COMPACT_BELOW - 0.02}px)`),
    narrow:  useMediaQuery(`(max-width: ${NARROW_BELOW - 0.02}px)`),
    phone:   useMediaQuery(`(max-width: ${PHONE_BELOW - 0.02}px)`),
  }

  return viewport
}
