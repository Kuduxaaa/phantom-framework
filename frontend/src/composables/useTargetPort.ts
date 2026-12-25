/**
 * What a target's host stands for on screen: the one port the scope limits
 * it to, or a note that every port is meant when it was added with one, so
 * a typed port never disappears without a word.
 */

import { computed, type Ref } from 'vue'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Target } from '@/types'
import { portsOf } from '@/utils/scopePatterns'
import { typedAddress } from '@/utils/typedAddress'

export function useTargetPort(target: Ref<Target>) {
  const workspace = useWorkspaceStore()

  const only = computed<number | null>(() => {
    const current = workspace.current
    const ports = current?.scope_enabled ? portsOf(target.value.identifier, current.scope_rules.in) : 'every'

    return ports !== 'every' && ports.length === 1 ? ports[0]! : null
  })

  const every = computed<boolean>(() => only.value === null && Boolean(new URL(typedAddress(target.value.identifier) ?? 'http://none').port))

  return { only, every }
}
