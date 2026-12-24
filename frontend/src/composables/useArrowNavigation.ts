/**
 * Arrow-key navigation for a list of buttons or links inside `root`.
 *
 * Items are found with `selector` at the time of the key press, so lists
 * that change (filtered rows, new workspaces) keep working. Disabled and
 * hidden items are skipped. Typing in a field inside the list is never
 * intercepted.
 */

import { onBeforeUnmount, onMounted, type Ref } from 'vue'
import { nextFocusIndex, type ListOrientation } from '@/utils/rovingFocus'

function focusable(root: HTMLElement, selector: string): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(selector)).filter(
    (item) => !item.hasAttribute('disabled') && item.getAttribute('aria-hidden') !== 'true' && item.offsetParent !== null,
  )
}

export function useArrowNavigation(root: Ref<HTMLElement | null>, selector: string, orientation: ListOrientation = 'vertical'): void {
  function onKeydown(event: KeyboardEvent): void {
    const target = event.target as HTMLElement | null

    if (!root.value || event.altKey || event.ctrlKey || event.metaKey || target?.closest('input, textarea, select, [contenteditable="true"]')) {
      return
    }

    const items = focusable(root.value, selector)
    const index = items.findIndex((item) => item === document.activeElement || item.contains(document.activeElement))
    const next = nextFocusIndex(index, items.length, event.key, orientation)

    if (next === null || index < 0) {
      return
    }

    event.preventDefault()
    items[next]?.focus()
  }

  onMounted(() => root.value?.addEventListener('keydown', onKeydown))
  onBeforeUnmount(() => root.value?.removeEventListener('keydown', onKeydown))
}
