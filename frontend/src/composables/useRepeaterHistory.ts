/**
 * The send history of the active Repeater tab: its sends newest first,
 * one send opened with the exact request it sent and its response,
 * restoring that request as the draft, a note per send, and comparing a
 * send's response with the previous or the latest one in the Comparer.
 * The state is shared by every caller (the popover lists, the pane
 * compares).
 */

import { ref, watch } from 'vue'
import { proxyApi, repeaterApi } from '@/api/resources'
import type { FlowDetail } from '@/api/types'
import type { SendRead, SendSummary } from '@/api/repeaterTypes'
import { useRepeaterDraft } from '@/composables/useRepeaterDraft'
import { useComparerStore } from '@/stores/comparer'
import { useRepeaterStore } from '@/stores/repeater'
import { useUiStore } from '@/stores/ui'

export interface OpenSend {
  send: SendRead
  flow: FlowDetail | null
}

const viewing = ref<OpenSend | null>(null)
const sends = ref<SendSummary[]>([])
const more = ref<number | null>(null)
const loading = ref<boolean>(false)

export function useRepeaterHistory() {
  const store = useRepeaterStore()
  const comparer = useComparerStore()
  const draft = useRepeaterDraft()
  const ui = useUiStore()

  async function load(append = false): Promise<void> {
    const id = store.activeId

    if (id === null) {
      sends.value = []

      return
    }

    loading.value = true

    try {
      const page = await repeaterApi.sends(store.requireVault(), id, append ? more.value ?? undefined : undefined)

      sends.value = append ? [...sends.value, ...page.items] : page.items
      more.value = page.next_before_id
    } catch (error) {
      ui.fail(error)
    } finally {
      loading.value = false
    }
  }

  async function flowOf(send: SendSummary): Promise<FlowDetail | null> {
    return send.flow_id === null ? null : proxyApi.flow(store.requireVault(), send.flow_id).catch(() => null)
  }

  async function open(send: SendSummary): Promise<void> {
    try {
      const [detail, flow] = await Promise.all([repeaterApi.sendDetail(store.requireVault(), send.tab_id, send.id), flowOf(send)])

      viewing.value = { send: detail, flow }
    } catch (error) {
      ui.fail(error)
    }
  }

  function close(): void {
    viewing.value = null
  }

  async function restore(send: SendSummary): Promise<void> {
    try {
      await draft.flush(send.tab_id)

      const tab = await repeaterApi.restore(store.requireVault(), send.tab_id, send.id)

      store.details = { ...store.details, [tab.id]: tab }
      store.dirty = { ...store.dirty, [tab.id]: false }
      store.upsert(tab)
      viewing.value = null
      ui.notify(`Restored the request of send #${send.id}`)
    } catch (error) {
      ui.fail(error)
    }
  }

  async function note(send: SendSummary, value: string): Promise<void> {
    const text = value.trim() || null

    if (text === send.note) {
      return
    }

    try {
      const saved = await repeaterApi.noteSend(store.requireVault(), send.tab_id, send.id, text)

      sends.value = sends.value.map((item) => (item.id === saved.id ? { ...item, note: saved.note } : item))

      if (viewing.value?.send.id === saved.id) {
        viewing.value = { ...viewing.value, send: { ...viewing.value.send, note: saved.note } }
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Put two sends' responses in the Comparer, older on the left. `other`
   * is the previous or the latest send that has a response (cancelled
   * sends and pruned flows are skipped). Resolves to whether both
   * responses could be loaded.
   */
  async function compare(send: SendSummary, other: 'previous' | 'latest'): Promise<boolean> {
    const index = sends.value.findIndex((item) => item.id === send.id)
    const answered = (item: SendSummary): boolean => item.flow_id !== null && item.id !== send.id
    const partner = other === 'previous' ? sends.value.slice(index + 1).find(answered) : sends.value.find(answered)

    if (!partner || (other === 'latest' && partner.id < send.id)) {
      ui.notify(other === 'previous' ? 'There is no earlier send to compare with' : 'This is the latest send')

      return false
    }

    const [older, newer] = partner.id < send.id ? [partner, send] : [send, partner]
    const [left, right] = await Promise.all([flowOf(older), flowOf(newer)])

    if (!left || !right) {
      ui.notify('A response is no longer in history (deleted or pruned)')

      return false
    }

    await comparer.place(left, 'left')
    await comparer.place(right, 'right')

    return true
  }

  watch(() => (store.activeId === null ? undefined : store.results[store.activeId]), () => {
    viewing.value = null
  })

  watch(() => store.activeId, () => {
    viewing.value = null
    sends.value = []
    more.value = null
  })

  return { sends, more, loading, viewing, load, open, close, restore, note, compare }
}
