/**
 * The editable configuration of the open attack.
 *
 * A draft is edited locally and saved to the backend shortly after the
 * last change (only drafts accept configuration changes); every save is
 * followed by a fresh estimate, so totals, warnings and the reasons an
 * attack cannot start always come from the backend. `ready` saves what is
 * still waiting, so an attack starts with what the screen shows. Attacks
 * that already ran are shown read-only.
 */

import { computed, nextTick, reactive, ref, watch, type Ref } from 'vue'
import { intruderApi } from '@/api/resources'
import type { Attack, AttackEstimate, AttackMatcher, AttackOptions, AttackStrategy, PayloadSet } from '@/api/intruderTypes'
import { useIntruderStore } from '@/stores/intruder'
import { useUiStore } from '@/stores/ui'
import { scanTemplate, sharedSet } from '@/utils/intruder'
import { followHost } from '@/utils/repeaterTarget'

const SAVE_DELAY_MS = 600

export interface AttackDraft {
  scheme:       'http' | 'https'
  host:         string
  port:         number
  template:     string
  strategy:     AttackStrategy
  payload_sets: PayloadSet[]
  matchers:     AttackMatcher[]
  options:      AttackOptions
}

function draftOf(attack: Attack): AttackDraft {
  return JSON.parse(JSON.stringify({
    scheme:       attack.scheme === 'http' ? 'http' : 'https',
    host:         attack.host,
    port:         attack.port,
    template:     attack.template,
    strategy:     attack.strategy,
    payload_sets: attack.payload_sets,
    matchers:     attack.matchers,
    options:      attack.options,
  }))
}

export function useAttackDraft(attack: Ref<Attack | null>) {
  const intruder = useIntruderStore()
  const ui = useUiStore()

  const draft = reactive<AttackDraft>({
    scheme: 'https', host: '', port: 443, template: '', strategy: 'sniper', payload_sets: [], matchers: [],
    options: { concurrency: 4, rate: 10, jitter_ms: 0, timeout: 30, retries: 1, follow_redirects: false, update_content_length: true, auth_failures: 20, baseline: true },
  })

  const estimate = ref<AttackEstimate | null>(null)
  const saveState = ref<'idle' | 'saving' | 'saved' | 'error'>('idle')
  const saveError = ref<string | null>(null)

  const editable = computed<boolean>(() => attack.value?.status === 'draft')
  const positions = computed(() => scanTemplate(draft.template).positions)

  let loadedId: number | null = null
  let timer: number | null = null
  let syncing = false
  let edits = 0
  let stored = 0
  let writing: Promise<void> = Promise.resolve()

  async function refreshEstimate(): Promise<void> {
    if (!attack.value) {
      return
    }

    try {
      estimate.value = await intruderApi.estimate(attack.value.id)
    } catch {
      estimate.value = null
    }
  }

  function save(): Promise<void> {
    writing = writing.then(write)

    return writing
  }

  /**
   * Write the draft once; `stored` tells whether edits came after it.
   */
  async function write(): Promise<void> {
    const current = attack.value
    const taken = edits

    if (!current || !editable.value) {
      return
    }

    if (draft.payload_sets.some((set) => set.source.kind === 'collection' && !set.source.collection_id)) {
      saveState.value = 'idle'

      return
    }

    saveState.value = 'saving'

    try {
      await intruder.update(current.id, JSON.parse(JSON.stringify(draft)))
      stored = taken
      saveState.value = 'saved'
      saveError.value = null
      await refreshEstimate()
    } catch (error) {
      saveState.value = 'error'
      saveError.value = error instanceof Error ? error.message : String(error)
    }
  }

  function stopTimer(): void {
    if (timer !== null) {
      window.clearTimeout(timer)
      timer = null
    }
  }

  /**
   * Save every edit made so far and read a fresh estimate.
   *
   * Returns:
   *     Why the attack cannot start as it is on screen, or null.
   */
  async function ready(): Promise<string | null> {
    await nextTick()
    stopTimer()
    await writing

    if (stored < edits) {
      await save()
    }

    if (stored < edits) {
      return saveState.value === 'error' ? `The last change was not saved: ${saveError.value}` : 'Choose a payload collection first'
    }

    await refreshEstimate()

    if (!estimate.value) {
      return 'Could not check the attack. Try again.'
    }

    return estimate.value.can_start ? null : estimate.value.problems.join(' · ') || 'Cannot start yet'
  }

  function schedule(): void {
    if (syncing || !editable.value) {
      return
    }

    edits += 1
    stopTimer()

    timer = window.setTimeout(() => {
      timer = null
      void save()
    }, SAVE_DELAY_MS)
  }

  /**
   * Keep one payload set per position for pitchfork and cluster bomb,
   * and one shared set for sniper and battering ram.
   */
  function alignSets(): void {
    const names = positions.value.map((position) => position.name)
    const first = draft.payload_sets[0] ?? { source: { kind: 'list', values: [] }, processing: [] } as PayloadSet

    if (sharedSet(draft.strategy)) {
      if (draft.payload_sets.length !== 1 || draft.payload_sets[0]?.position) {
        draft.payload_sets = [{ ...first, position: null }]
      }

      return
    }

    const byName = new Map(draft.payload_sets.map((set) => [set.position ?? names[0] ?? '1', set]))

    draft.payload_sets = names.map((name) => ({ ...(byName.get(name) ?? { source: { kind: 'list', values: [] }, processing: [] }), position: name }))
  }

  watch(attack, (value) => {
    if (!value) {
      loadedId = null

      return
    }

    if (value.id !== loadedId || !editable.value) {
      if (loadedId !== null && value.id !== loadedId && stored < edits) {
        void intruderApi.update(loadedId, JSON.parse(JSON.stringify(draft))).catch((error) => ui.fail(error))
      }

      syncing = true
      stopTimer()
      stored = edits
      Object.assign(draft, draftOf(value))
      loadedId = value.id

      if (editable.value) {
        alignSets()
      }
      saveState.value = 'idle'
      void refreshEstimate()
      void nextTick(() => (syncing = false))
    }
  }, { immediate: true })

  watch(() => [draft.strategy, positions.value.length], () => {
    if (editable.value && !syncing) {
      alignSets()
    }
  })

  watch(draft, schedule, { deep: true })

  /**
   * The template's Host header follows the address while it names it.
   */
  watch(() => ({ scheme: draft.scheme, host: draft.host, port: draft.port }), (next, before) => {
    if (editable.value && !syncing && next.host) {
      draft.template = followHost({ ...before, raw: draft.template }, next)
    }
  })

  return { draft, estimate, editable, positions, saveState, saveError, save, ready, refreshEstimate }
}

export type AttackDraftState = ReturnType<typeof useAttackDraft>
