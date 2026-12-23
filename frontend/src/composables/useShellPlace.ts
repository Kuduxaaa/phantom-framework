/**
 * Where the shell is: the module on screen, and whether it is shared
 * across vaults (the libraries and Settings) or part of the active one.
 */

import { computed, type ComputedRef } from 'vue'
import { useRoute } from 'vue-router'
import { isSharedView, viewOfPath } from '@/utils/navItems'

export interface ShellPlace {
  view:   ComputedRef<string>
  shared: ComputedRef<boolean>
}

export function useShellPlace(): ShellPlace {
  const route = useRoute()

  const view = computed<string>(() => viewOfPath(route.path))
  const shared = computed<boolean>(() => isSharedView(view.value))

  return { view, shared }
}
