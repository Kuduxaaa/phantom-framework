/**
 * Start a finding from a request of the history: its target when one
 * matches the host, its URL, and a `[[flow:id]]` reference, so the
 * finding keeps the request it was found in as its evidence.
 */

import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'

export interface FlowOrigin {
  id:     number
  method: string
  scheme: string
  host:   string
  port:   number
  path:   string
}

export function useFindingFromFlow(): (flow: FlowOrigin) => void {
  const ui = useUiStore()
  const targets = useTargetsStore()

  return (flow) => {
    const target = targets.items.find((item) => item.identifier.replace(/^\w+:\/\//, '').split(/[/:]/)[0]?.toLowerCase() === flow.host.toLowerCase())

    ui.open('finding', {
      targetId: target?.id,
      prefill:  {
        title:       `${flow.method} ${flow.path}`.slice(0, 200),
        affectedUrl: `${flow.scheme}://${flow.host}${[80, 443].includes(flow.port) ? '' : `:${flow.port}`}${flow.path}`,
        description: `Found in [[flow:${flow.id}]].`,
      },
    })
  }
}
