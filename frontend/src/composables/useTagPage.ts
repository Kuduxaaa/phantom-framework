/**
 * Everything that carries one tag in the active workspace: its annotations
 * (read page by page from the backend), the captured requests, targets
 * and findings they belong to, and their bookmarks and notes. Reloads
 * when annotations or the tag change, from any window or agent.
 */

import { computed, onBeforeUnmount, ref, watch, type Ref } from 'vue'
import { toProxyEntry } from '@/api/adapters'
import type { Annotation, Tag } from '@/api/annotationTypes'
import { realtime } from '@/api/realtime'
import { annotationsApi, proxyApi } from '@/api/resources'
import { useAnnotationsStore } from '@/stores/annotations'
import { useFindingsStore } from '@/stores/findings'
import { useTargetsStore } from '@/stores/targets'
import { useWorkspaceStore } from '@/stores/workspace'
import type { ProxyEntry } from '@/types'
import { groupByKind, joinObjects } from '@/utils/tagPage'

const MAX_ANNOTATIONS = 5000
const MAX_FLOWS = 2000
const RELOAD_DELAY_MS = 300

/**
 * Read every annotation with the tag, newest first, up to a safe cap.
 */
async function readAnnotations(tagId: number): Promise<Annotation[]> {
  const all: Annotation[] = []

  let before: number | undefined

  while (all.length < MAX_ANNOTATIONS) {
    const page = await annotationsApi.byTag(tagId, before)

    all.push(...page)

    if (page.length < 1000) {
      break
    }

    before = page[page.length - 1]?.id ?? undefined
  }

  return all
}

/**
 * Read the captured requests carrying the tag, newest first, up to a cap.
 */
async function readFlows(tagId: number): Promise<ProxyEntry[]> {
  const all: ProxyEntry[] = []

  let before: number | undefined

  while (all.length < MAX_FLOWS) {
    const page = await proxyApi.flows({ tag: [tagId], before_id: before, limit: 1000 })

    all.push(...page.map(toProxyEntry))

    if (page.length < 1000) {
      break
    }

    before = page[page.length - 1]?.id
  }

  return all
}

export function useTagPage(tagId: Ref<number | null>) {
  const workspace = useWorkspaceStore()
  const annotations = useAnnotationsStore()
  const targets = useTargetsStore()
  const findings = useFindingsStore()

  const items = ref<Annotation[]>([])
  const flows = ref<ProxyEntry[]>([])
  const loading = ref<boolean>(false)
  const error = ref<string | null>(null)
  const loaded = ref<boolean>(false)

  let timer: number | null = null
  let seq = 0

  const tag = computed<Tag | undefined>(() => (tagId.value === null ? undefined : annotations.tagById.get(tagId.value)))
  const groups = computed(() => groupByKind(items.value))

  const flowRows = computed(() => joinObjects(groups.value.flow, flows.value))
  const targetRows = computed(() => joinObjects(groups.value.target, targets.items))
  const findingRows = computed(() => joinObjects(groups.value.finding, findings.items))

  const bookmarked = computed<number>(() => items.value.filter((item) => item.bookmarked).length)
  const noted = computed<number>(() => items.value.filter((item) => item.note).length)

  async function load(): Promise<void> {
    const id = tagId.value
    const current = ++seq

    if (!workspace.ready || id === null) {
      items.value = []
      flows.value = []

      return
    }

    loading.value = true

    try {
      const [annotationList, flowList] = await Promise.all([
        readAnnotations(id),
        readFlows(id),
        targets.items.length ? Promise.resolve() : targets.load(),
        findings.items.length ? Promise.resolve() : findings.load(),
      ])

      if (current === seq) {
        items.value = annotationList
        flows.value = flowList
        error.value = null
        loaded.value = true
      }
    } catch (failure) {
      if (current === seq) {
        error.value = failure instanceof Error ? failure.message : String(failure)
      }
    } finally {
      if (current === seq) {
        loading.value = false
      }
    }
  }

  function reloadSoon(): void {
    if (timer !== null) {
      window.clearTimeout(timer)
    }

    timer = window.setTimeout(() => {
      timer = null
      void load()
    }, RELOAD_DELAY_MS)
  }

  const stops = [
    realtime.on('annotation.updated', reloadSoon),
    realtime.on('tag.updated', reloadSoon),
  ]

  watch([tagId, () => workspace.ready], () => {
    loaded.value = false
    void load()
  }, { immediate: true })

  onBeforeUnmount(() => {
    stops.forEach((stop) => stop())

    if (timer !== null) {
      window.clearTimeout(timer)
    }
  })

  return { tag, items, flowRows, targetRows, findingRows, bookmarked, noted, loading, loaded, error, reload: load }
}

export type TagPageState = ReturnType<typeof useTagPage>
