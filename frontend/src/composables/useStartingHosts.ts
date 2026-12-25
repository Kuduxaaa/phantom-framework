/**
 * Hosts a blank request can start with: those the scope names, then the
 * newest target at the address it was added with.
 */

import { computed, type ComputedRef } from 'vue'
import { useTargetsStore } from '@/stores/targets'
import { useWorkspaceStore } from '@/stores/workspace'
import { typedAddress } from '@/utils/typedAddress'

export function useStartingHosts(): ComputedRef<string[]> {
  const targets = useTargetsStore()
  const workspace = useWorkspaceStore()

  return computed(() => {
    const host = targets.newest?.identifier
    const typed = host ? typedAddress(host) : null
    const newest = typed ? new URL(typed).host : host

    return [...(workspace.current?.scope_rules.in ?? []), ...(newest ? [newest] : [])]
  })
}
