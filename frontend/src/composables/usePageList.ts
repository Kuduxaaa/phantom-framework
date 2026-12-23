/**
 * Whether the page's own list beside the sidebar is folded away, so the
 * page gets its room. One choice for every page, remembered on this
 * machine. In a narrow window the list has no column: `present` says the
 * page has one and `open` whether it is unfolded from the page's name.
 */

import { useLocalStorage } from '@vueuse/core'
import { ref } from 'vue'

const folded = useLocalStorage<boolean>('phantom.pageList.folded', false)

const open = ref<boolean>(false)
const present = ref<number>(0)

export function usePageList() {
  return {
    folded,
    open,
    present,
    toggle: (): void => {
      folded.value = !folded.value
    },
  }
}
