/**
 * The comparison open in the Comparer, kept by the backend
 * (`docs/guides/comparer.md`).
 *
 * One working comparison is filled by picking flows; it is
 * restored on reload. A saved comparison can be opened instead and its
 * sides and options changed in place; picking a flow from another tool
 * always goes to the working comparison, so a saved one is never
 * overwritten by accident. Only flow ids and options are stored: the
 * exchanges are loaded from history, and a side whose flow was deleted
 * reads as missing. Intruder results that are not saved to history are
 * compared for this session only (their side is stored empty).
 *
 * Options are written to the comparison (debounced) and remembered as
 * the starting options of new comparisons. The last opened comparison
 * is a UI preference.
 */

import { defineStore } from 'pinia'
import { StorageSerializers, useLocalStorage } from '@vueuse/core'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { comparerApi, proxyApi } from '@/api/resources'
import type { Comparison, ComparisonEvent, ComparisonFlow, ComparisonOptions, ComparisonUpdate } from '@/api/comparerTypes'
import type { FlowDetail } from '@/api/types'
import { useComparisonsStore } from '@/stores/comparisons'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { DEFAULT_OPTIONS, withDefaults } from '@/utils/comparerOptions'

export type ComparerSide = 'left' | 'right'

const SIDES: ComparerSide[] = ['left', 'right']

const OPTIONS_DELAY = 400

export const useComparerStore = defineStore('comparer', () => {
  const workspace = useWorkspaceStore()
  const saved = useComparisonsStore()
  const ui = useUiStore()

  const remembered = useLocalStorage<ComparisonOptions>('phantom.comparer.defaults', { ...DEFAULT_OPTIONS }, { mergeDefaults: true })
  const opened = useLocalStorage<number | null>('phantom.comparer.open', null, { serializer: StorageSerializers.number })

  const current = ref<Comparison | null>(null)
  const left = ref<FlowDetail | null>(null)
  const right = ref<FlowDetail | null>(null)
  const ids = ref<Record<ComparerSide, number | null>>({ left: null, right: null })
  const loading = ref<boolean>(false)
  const options = computed<ComparisonOptions>(() => withDefaults(current.value?.options ?? remembered.value))
  const details = { left, right }

  const missing = computed<Record<ComparerSide, ComparisonFlow | null>>(() => ({
    left:  !left.value && current.value?.left?.missing ? current.value.left : null,
    right: !right.value && current.value?.right?.missing ? current.value.right : null,
  }))

  let echoes = 0
  let queue: Promise<void> = Promise.resolve()
  let pending: Partial<ComparisonOptions> = {}
  let timer: ReturnType<typeof setTimeout> | null = null

  function sides(): ComparisonUpdate {
    return { left_flow_id: ids.value.left, right_flow_id: ids.value.right }
  }

  /**
   * Write to the open comparison (the working one is created on first
   * use), one write at a time.
   */
  function write(input: ComparisonUpdate): Promise<void> {
    const target = current.value

    if (!workspace.ready) {
      return queue
    }

    queue = queue.then(async () => {
      echoes += 1

      try {
        const result = target?.saved
          ? await comparerApi.update(target.id, input)
          : await comparerApi.saveWorking(target ? input : { ...input, options: { ...options.value, ...input.options } })

        if ((current.value === null ? !result.saved : current.value.id === result.id)) {
          current.value = { ...result, options: withDefaults({ ...result.options, ...pending }) }
        }

        saved.upsert(result)
      } catch (error) {
        echoes -= 1
        ui.fail(error)
      }
    })

    return queue
  }

  function set(side: ComparerSide, flow: FlowDetail | null): void {
    details[side].value = flow
    ids.value = { ...ids.value, [side]: flow && flow.id > 0 ? flow.id : null }
  }

  async function sideDetail(side: ComparisonFlow | null): Promise<FlowDetail | null> {
    return side && !side.missing ? proxyApi.flow(side.id).catch(() => null) : null
  }

  async function apply(comparison: Comparison | null): Promise<void> {
    const [a, b] = !workspace.ready ? [null, null] : await Promise.all([sideDetail(comparison?.left ?? null), sideDetail(comparison?.right ?? null)])

    current.value = comparison
    left.value = a
    right.value = b
    ids.value = { left: comparison?.left_flow_id ?? null, right: comparison?.right_flow_id ?? null }
  }

  async function flushOptions(): Promise<void> {
    if (timer) {
      clearTimeout(timer)
      timer = null
    }

    const changes = pending

    pending = {}

    if (current.value && Object.keys(changes).length) {
      await write({ options: changes })
    }

    await queue
  }

  /**
   * Open a saved comparison, or the working one (`null`).
   */
  async function open(id: number | null): Promise<void> {
    await flushOptions()
    loading.value = true

    try {
      await apply(id === null ? await comparerApi.working() : await comparerApi.get(id))
      opened.value = id
    } finally {
      loading.value = false
    }
  }

  async function load(): Promise<void> {
    await apply(null)

    if (!workspace.ready) {
      return
    }

    await open(opened.value).catch(() => open(null)).catch(ui.fail)
  }

  /**
   * Put a flow into the working comparison. Without a side it fills A
   * first, then B, so two picks make a comparison.
   */
  async function place(flow: FlowDetail, side?: ComparerSide): Promise<ComparerSide> {
    if (current.value?.saved) {
      await open(null)
    }

    const target: ComparerSide = side ?? (left.value === null || right.value !== null ? 'left' : 'right')

    set(target, flow)

    if (!side && target === 'left') {
      set('right', null)
    }

    void write(sides())

    return target
  }

  function swap(): void {
    ;[left.value, right.value] = [right.value, left.value]
    ids.value = { left: ids.value.right, right: ids.value.left }

    if (current.value) {
      current.value = { ...current.value, left: current.value.right, right: current.value.left }
    }

    void write(sides())
  }

  function clear(side?: ComparerSide): void {
    for (const item of SIDES) {
      if (!side || side === item) set(item, null)
    }

    void write(sides())
  }

  function setOption<K extends keyof ComparisonOptions>(key: K, value: ComparisonOptions[K]): void {
    remembered.value = { ...withDefaults(remembered.value), [key]: value }

    if (!current.value) {
      return
    }

    current.value = { ...current.value, options: { ...options.value, [key]: value } }
    pending = { ...pending, [key]: value }

    if (timer) clearTimeout(timer)

    timer = setTimeout(() => void flushOptions(), OPTIONS_DELAY)
  }

  /**
   * Save what is open as a new named comparison and open it.
   */
  async function saveAs(title: string, note: string | null): Promise<Comparison> {
    await flushOptions()

    const created = await saved.create({ title, note, ...sides(), options: options.value })

    current.value = created
    opened.value = created.id

    return created
  }

  /**
   * Flows deleted from history: their sides read as missing.
   */
  function forgetFlows(removed: Set<number>): void {
    for (const side of SIDES) {
      const detail = details[side].value

      if (detail && removed.has(detail.id)) {
        details[side].value = null

        const kept = current.value?.[side]

        if (current.value && kept) {
          current.value = { ...current.value, [side]: { ...kept, missing: true } }
        }
      }
    }
  }

  function onUpdated(event: ComparisonEvent): void {
    const target = event.comparison

    if (!target || !workspace.ready) {
      return
    }

    if (current.value?.id === target.id && echoes > 0) {
      echoes -= 1

      return
    }

    comparerApi.get(target.id).then((comparison) => {
      saved.upsert(comparison)

      if (current.value?.id !== comparison.id || timer) {
        return
      }

      const moved = comparison.left_flow_id !== ids.value.left || comparison.right_flow_id !== ids.value.right

      return moved ? apply(comparison) : void (current.value = comparison)
    }).catch(() => undefined)
  }

  realtime.on('comparison.updated', (message) => onUpdated(message.data as ComparisonEvent))

  realtime.on('comparison.deleted', (message) => {
    const event = message.data as ComparisonEvent

    if (event.id === undefined) {
      return
    }

    saved.forget(event.id)

    if (current.value?.id === event.id) {
      void open(null).catch(ui.fail)
    }
  })

  watch(() => workspace.ready, () => void load(), { immediate: true })

  return {
    left, right, current, ids, options, missing, loading,
    open, load, place, swap, clear, setOption, saveAs, forgetFlows, flushOptions,
  }
})
