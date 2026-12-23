/**
 * The navigation drawer of a narrow window: the sidebar, opened from the page's top bar (or Ctrl+B) over the page
 * and closed by the backdrop, Escape, or going to another page.
 */

import { ref, type Ref } from 'vue'

interface NavDrawer {
  open:   Ref<boolean>
  toggle: () => void
  close:  () => void
}

const open = ref<boolean>(false)

export function useNavDrawer(): NavDrawer {
  return {
    open,
    toggle: () => { open.value = !open.value },
    close:  () => { open.value = false },
  }
}
