/**
 * Results of the open attack: server-side sort and filters, keyset
 * pages loaded as the table scrolls, the selected result's detail, and
 * live updates while the attack runs.
 *
 * `attack.results` events carry counts only; on each one the rows already
 * loaded are fetched again (at most once a second), so the sort and the
 * filters stay exact while new results arrive.
 */

import { computed, ref, watch, type Ref } from 'vue'
import { intruderApi } from '@/api/resources'
import type { Attack, AttackResult, AttackResultDetail, ResultSort } from '@/api/intruderTypes'
import { useIntruderStore } from '@/stores/intruder'
import { useUiStore } from '@/stores/ui'
import { EMPTY_FILTERS, resultQuery, type ResultFilters } from '@/utils/intruderQuery'

const PAGE = 200
const LIVE_MAX = 1000
const LIVE_INTERVAL_MS = 1000

export function useAttackResults(attack: Ref<Attack | null>) {
  const intruder = useIntruderStore()
  const ui = useUiStore()

  const rows = ref<AttackResult[]>([])
  const original = ref<AttackResult | null>(null)
  const cursor = ref<string | null>(null)
  const loading = ref<boolean>(false)
  const sort = ref<ResultSort>('index')
  const order = ref<'asc' | 'desc'>('asc')
  const filters = ref<ResultFilters>({ ...EMPTY_FILTERS })
  const selected = ref<number | null>(null)
  const detail = ref<AttackResultDetail | null>(null)

  const query = computed(() => resultQuery(filters.value, sort.value, order.value))

  let generation = 0
  let lastLive = 0
  let liveTimer: number | null = null

  async function fetchPage(after: string | null, limit: number) {
    const current = attack.value

    if (!current) {
      return null
    }

    return intruderApi.results(intruder.requireVault(), current.id, { ...query.value, after: after ?? undefined, limit })
  }

  async function reload(limit = PAGE): Promise<void> {
    const mine = ++generation

    loading.value = true

    try {
      const page = await fetchPage(null, Math.min(LIVE_MAX, Math.max(PAGE, limit)))

      if (page && mine === generation) {
        rows.value = page.items
        original.value = page.original
        cursor.value = page.next_cursor
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      if (mine === generation) {
        loading.value = false
      }
    }
  }

  async function more(): Promise<void> {
    if (!cursor.value || loading.value) {
      return
    }

    const mine = generation

    loading.value = true

    try {
      const page = await fetchPage(cursor.value, PAGE)

      if (page && mine === generation) {
        rows.value = [...rows.value, ...page.items]
        cursor.value = page.next_cursor
      }
    } finally {
      loading.value = false
    }
  }

  async function select(index: number | null): Promise<void> {
    selected.value = index
    detail.value = null

    if (index === null || !attack.value) {
      return
    }

    try {
      const result = index < 0
        ? await intruderApi.original(intruder.requireVault(), attack.value.id)
        : await intruderApi.result(intruder.requireVault(), attack.value.id, index)

      if (selected.value === index) {
        detail.value = result
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  function sortBy(column: ResultSort): void {
    if (sort.value === column) {
      order.value = order.value === 'asc' ? 'desc' : 'asc'
    } else {
      sort.value = column
      order.value = column === 'index' ? 'asc' : 'desc'
    }
  }

  function live(): void {
    const wait = LIVE_INTERVAL_MS - (Date.now() - lastLive)

    if (liveTimer !== null) {
      return
    }

    liveTimer = window.setTimeout(() => {
      liveTimer = null
      lastLive = Date.now()
      void reload(rows.value.length)
    }, Math.max(0, wait))
  }

  watch(() => attack.value?.id, () => {
    selected.value = null
    detail.value = null
    rows.value = []
    original.value = null
    void reload()
  }, { immediate: true })

  watch(query, () => void reload(), { deep: true })

  watch(() => (attack.value ? intruder.ticks[attack.value.id] : 0), live)

  watch(() => attack.value?.status, (status, previous) => {
    if (previous === 'running' && status !== 'running') {
      live()
    }
  })

  return { rows, original, cursor, loading, sort, order, filters, query, selected, detail, reload, more, select, sortBy }
}

export type AttackResultsState = ReturnType<typeof useAttackResults>
