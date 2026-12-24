/**
 * The object a list page has open, from its address (`/scans/12`): the
 * id, a way to open another, and the way back to the list once the open
 * one is gone (deleted, or not in this workspace).
 */

import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { idParam } from '@/utils/tagPage'

export function useRouteObject(base: string, state: { exists: (id: number) => boolean; ready: () => boolean }) {
  const route = useRoute()
  const router = useRouter()

  const id = computed<number | null>(() => (route.path.startsWith(base) ? idParam(route.params.id) : null))

  watch(() => id.value !== null && state.ready() && !state.exists(id.value), (gone) => {
    if (gone) {
      void router.replace(base)
    }
  }, { immediate: true })

  return {
    id,
    open: (next: number): void => void router.push(`${base}/${next}`),
  }
}
