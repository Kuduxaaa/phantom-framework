<script setup lang="ts">
/**
 * How payloads are combined (the strategy, explained in one line) and
 * the payload sets: one shared set for sniper and battering ram, one per
 * position for pitchfork and cluster bomb. Counts come from the latest
 * backend estimate.
 */

import { computed } from 'vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PPayloadSetRow from './PPayloadSetRow.vue'
import type { AttackStrategy } from '@/api/intruderTypes'
import type { AttackDraftState } from '@/composables/useAttackDraft'
import { STRATEGIES, sharedSet } from '@/utils/intruder'

interface Props {
  state: AttackDraftState
}

const props = defineProps<Props>()

const strategyOptions = STRATEGIES.map(({ value, label }) => ({ value, label }))

const strategy = computed<AttackStrategy>({
  get: () => props.state.draft.strategy,
  set: (value) => {
    props.state.draft.strategy = value
  },
})

const explanation = computed<string>(() => STRATEGIES.find((item) => item.value === strategy.value)?.text ?? '')

function labelOf(position: string | null | undefined): string {
  if (sharedSet(strategy.value) || !position) {
    return props.state.positions.value.length > 1 ? 'All positions' : '§1'
  }

  return `§${position}`
}

function countOf(index: number): number | null {
  return props.state.estimate.value?.sets[index]?.count ?? null
}

/**
 * Whether a set feeds a position in the request line.
 */
function inAddress(position: string | null | undefined): boolean {
  const end = props.state.draft.template.search(/\r?\n/)
  const fed = props.state.positions.value.filter((item) => sharedSet(strategy.value) || !position || item.name === position)

  return fed.some((item) => end < 0 || item.start < end)
}

function hintOf(position: string | null | undefined): string {
  const positions = props.state.positions.value

  if (sharedSet(strategy.value) || !position) {
    return positions[0]?.base ?? ''
  }

  return positions.find((item) => item.name === position)?.base ?? ''
}
</script>

<template>
  <section class="p-attack-payloads">
    <header>
      <h3>Payloads</h3>
      <PSegmented v-model="strategy" :options="strategyOptions" label="Strategy" :disabled="!state.editable.value" />
    </header>

    <p class="p-attack-payloads__explain">{{ explanation }}</p>

    <p v-if="!state.positions.value.length" class="p-attack-payloads__empty">Mark at least one position in the request.</p>

    <PPayloadSetRow
      v-for="(set, index) in state.draft.payload_sets"
      :key="`${strategy}-${set.position ?? 'shared'}-${index}`"
      v-model="state.draft.payload_sets[index]!"
      :label="labelOf(set.position)"
      :count="countOf(index)"
      :hint="hintOf(set.position)"
      :address="inAddress(set.position)"
      :disabled="!state.editable.value"
    />
  </section>
</template>

<style scoped>
.p-attack-payloads {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-attack-payloads header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.p-attack-payloads h3 {
  margin: 0;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-attack-payloads__explain,
.p-attack-payloads__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-attack-payloads__empty {
  color: var(--fg-faint);
}
</style>
