/**
 * Whether the page's own list beside the sidebar is folded away, so the
 * page gets its room. One choice for every page, remembered on this
 * machine.
 */

import { useLocalStorage } from '@vueuse/core'

const folded = useLocalStorage<boolean>('phantom.pageList.folded', false)

export function usePageList() {
  return {
    folded,
    toggle: (): void => {
      folded.value = !folded.value
    },
  }
}
