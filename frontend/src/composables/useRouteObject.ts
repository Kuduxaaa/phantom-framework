/**
 * The object a list page has open, from its address (`/scans/12`): the
 * id, a way to open another, and the way back to the list once the open
 * one is gone (deleted, or not in this workspace). `missing` is said when
 * the address named one that was never there.
 */

import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useUiStore } from '@/stores/ui'
import { idParam } from '@/utils/tagPage'

export function useRouteObject(base: string, state: { exists: (id: number) => boolean; ready: () => boolean; missing?: (id: number) => string }) {
  const route = useRoute()
  const router = useRouter()
  const ui = useUiStore()

  let seen: number | null = null

  const id = computed<number | null>(() => (route.path.startsWith(base) ? idParam(route.params.id) : null))

  watch(() => (id.value !== null && state.exists(id.value) ? id.value : null), (found) => {
    seen = found ?? seen
  }, { immediate: true })

  watch(() => id.value !== null && state.ready() && !state.exists(id.value), (gone) => {
    if (gone) {
      if (state.missing && id.value !== null && id.value !== seen) {
        ui.notify(state.missing(id.value))
      }

      void router.replace(base)
    }
  }, { immediate: true })

  return {
    id,
    open: (next: number): void => void router.push(`${base}/${next}`),
  }
}
