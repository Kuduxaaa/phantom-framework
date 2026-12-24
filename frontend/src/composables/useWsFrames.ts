/**
 * The messages of one WebSocket session: loaded from the backend in
 * pages of 200 with the current filters, appended live while the session
 * is open (`proxy.ws.frames` → fetch after the last loaded sequence), and
 * the session summary kept current (`proxy.ws.closed`). A frame whose list
 * payload was clipped is fetched whole when it is opened.
 */

import { computed, onBeforeUnmount, ref, watch, type Ref } from 'vue'
import { watchDebounced } from '@vueuse/core'
import { realtime } from '@/api/realtime'
import { wsApi } from '@/api/resources'
import type { FrameOpcode, WsClosedEvent, WsFrame, WsFramesEvent, WsSessionSummary } from '@/api/websocketTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { framesQuery, type FrameFilters } from '@/utils/websocket'

const PAGE = 200

export function useWsFrames(flowId: Ref<number>, initial: Ref<WsSessionSummary | null>) {
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const frames = ref<WsFrame[]>([])
  const summary = ref<WsSessionSummary | null>(initial.value)
  const loading = ref<boolean>(false)
  const exhausted = ref<boolean>(false)
  const selectedSeq = ref<number | null>(null)
  const selected = ref<WsFrame | null>(null)

  const direction = ref<FrameFilters['direction']>('all')
  const opcodes = ref<Set<FrameOpcode>>(new Set())
  const search = ref<string>('')
  const typed = ref<string>('')

  const filters = computed<FrameFilters>(() => ({ direction: direction.value, opcodes: opcodes.value, search: typed.value }))
  const open = computed<boolean>(() => Boolean(summary.value?.opened_at && !summary.value.closed_at))

  let generation = 0

  async function fetchPage(afterSeq: number | undefined): Promise<WsFrame[] | null> {
    if (!workspace.ready) {
      return null
    }

    const page = await wsApi.frames(flowId.value, { ...framesQuery(filters.value), after_seq: afterSeq, limit: PAGE })

    exhausted.value = page.next_after_seq === null

    return page.frames
  }

  async function reload(): Promise<void> {
    const mine = ++generation

    loading.value = true
    frames.value = []
    exhausted.value = false

    try {
      const page = await fetchPage(undefined)

      if (mine === generation && page) {
        frames.value = page
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      if (mine === generation) {
        loading.value = false
      }
    }
  }

  async function loadMore(): Promise<void> {
    if (loading.value || exhausted.value) {
      return
    }

    const mine = generation

    loading.value = true

    try {
      const page = await fetchPage(frames.value.at(-1)?.seq)

      if (mine === generation && page) {
        frames.value = [...frames.value, ...page]
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      loading.value = false
    }
  }

  async function select(frame: WsFrame | null): Promise<void> {
    selectedSeq.value = frame?.seq ?? null
    selected.value = frame

    if (!frame || !frame.payload.clipped || !workspace.ready) {
      return
    }

    try {
      const full = await wsApi.frame(flowId.value, frame.seq)

      if (selectedSeq.value === full.seq) {
        selected.value = full
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  const stopFrames = realtime.on('proxy.ws.frames', (message) => {
    const data = message.data as WsFramesEvent

    if (data.flow_id === flowId.value && exhausted.value && !loading.value) {
      exhausted.value = false
      void loadMore()
    }
  })

  const stopClosed = realtime.on('proxy.ws.closed', (message) => {
    const data = message.data as WsClosedEvent

    if (data.flow_id !== flowId.value || !summary.value) {
      return
    }

    summary.value = {
      ...summary.value,
      closed_at:      new Date().toISOString(),
      close_code:     data.close_code,
      close_reason:   data.close_reason,
      closed_by:      data.closed_by,
      client_frames:  data.client_frames,
      server_frames:  data.server_frames,
      dropped_frames: data.dropped_frames,
      error:          data.error,
    }

    exhausted.value = false
    void loadMore()
  })

  onBeforeUnmount(() => {
    stopFrames()
    stopClosed()
  })

  watchDebounced(search, (value) => (typed.value = value), { debounce: 250 })

  watch(initial, (value) => (summary.value = value))

  watch([flowId, filters], () => {
    selectedSeq.value = null
    selected.value = null
    void reload()
  }, { immediate: true })

  return { frames, summary, loading, exhausted, open, direction, opcodes, search, filters, selectedSeq, selected, loadMore, select, reload }
}

export type WsFramesState = ReturnType<typeof useWsFrames>
