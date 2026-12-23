/**
 * Where the shell is: the module on screen and the group it belongs to.
 */

import { computed, type ComputedRef } from 'vue'
import { useRoute } from 'vue-router'
import { groupOf, viewOfPath, type NavGroup } from '@/utils/navItems'

export interface ShellPlace {
  view:  ComputedRef<string>
  group: ComputedRef<NavGroup | null>
}

export function useShellPlace(): ShellPlace {
  const route = useRoute()

  const view = computed<string>(() => viewOfPath(route.path))
  const group = computed<NavGroup | null>(() => groupOf(view.value))

  return { view, group }
}
