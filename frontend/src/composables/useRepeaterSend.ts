/**
 * Sending a Repeater tab through the backend: the draft goes with the
 * send (the backend saves it first), the tab shows as sending until the
 * send ends, and Cancel stops it in flight. A refused send (out of scope,
 * malformed, already sending) shows its message in the response card and
 * records nothing; network and TLS failures come back as a failed send
 * with its flow.
 */

import { computed, ref } from 'vue'
import { ApiError } from '@/api/http'
import { repeaterApi } from '@/api/resources'
import { useRepeaterDraft } from '@/composables/useRepeaterDraft'
import { useRepeaterStore } from '@/stores/repeater'
import { useUiStore } from '@/stores/ui'

const sending = ref<Record<number, boolean>>({})

export function useRepeaterSend() {
  const store = useRepeaterStore()
  const draft = useRepeaterDraft()
  const ui = useUiStore()

  const activeSending = computed<boolean>(() => {
    const id = store.activeId

    return id !== null && Boolean(sending.value[id] || store.active?.sending)
  })

  function isSending(id: number): boolean {
    return Boolean(sending.value[id] || store.tabs.find((tab) => tab.id === id)?.sending)
  }

  async function send(id: number | null = store.activeId): Promise<void> {
    const detail = id === null ? undefined : store.details[id]

    if (id === null || !detail || isSending(id)) {
      return
    }

    sending.value = { ...sending.value, [id]: true }
    store.setResult(id, { flow: null, send: null, error: null })

    try {
      const result = await repeaterApi.send(id, detail.raw)

      draft.settle(id)
      store.upsert(result.tab)
      store.setResult(id, { flow: result.flow, send: result.send, error: null })

      if (result.send.status === 'cancelled') {
        ui.notify('Send cancelled')
      }
    } catch (error) {
      const message = error instanceof ApiError || error instanceof Error ? error.message : 'Send failed'

      store.setResult(id, { flow: null, send: null, error: message })
    } finally {
      sending.value = { ...sending.value, [id]: false }
    }
  }

  async function cancel(id: number | null = store.activeId): Promise<void> {
    if (id === null || !isSending(id)) {
      return
    }

    try {
      await repeaterApi.cancel(id)
    } catch (error) {
      ui.fail(error)
    }
  }

  return { activeSending, isSending, send, cancel }
}
