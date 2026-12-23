/**
 * Start a finding from a request of the history: its target when one
 * matches the host, its URL, a cURL command that repeats it as the proof
 * of concept (secrets masked, as in Copy as cURL), and a `[[flow:id]]`
 * reference, so the finding keeps the request it was found in.
 */

import { proxyApi } from '@/api/resources'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { curlCommand } from '@/utils/httpMessage'
import { maskText } from '@/utils/secrets'

export interface FlowOrigin {
  id:     number
  method: string
  scheme: string
  host:   string
  port:   number
  path:   string
}

export function useFindingFromFlow(): (flow: FlowOrigin) => Promise<void> {
  const ui = useUiStore()
  const targets = useTargetsStore()
  const vaults = useVaultsStore()

  /**
   * The cURL command of the stored request, or nothing when it is gone.
   */
  async function proof(id: number): Promise<string> {
    if (vaults.activeId === null) {
      return ''
    }

    return proxyApi.flow(vaults.activeId, id).then((detail) => maskText(curlCommand(detail).command)).catch(() => '')
  }

  return async (flow) => {
    const target = targets.items.find((item) => item.identifier.replace(/^\w+:\/\//, '').split(/[/:]/)[0]?.toLowerCase() === flow.host.toLowerCase())
    const poc = await proof(flow.id)

    ui.open('finding', {
      targetId: target?.id,
      prefill:  {
        title:       `${flow.method} ${flow.path}`.slice(0, 200),
        affectedUrl: `${flow.scheme}://${flow.host}${[80, 443].includes(flow.port) ? '' : `:${flow.port}`}${flow.path}`,
        description: `Found in [[flow:${flow.id}]].`,
        poc,
      },
    })
  }
}
