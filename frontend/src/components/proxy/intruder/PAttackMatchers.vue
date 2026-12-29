<script setup lang="ts">
/**
 * Grep matchers: rules evaluated on every response; each result records
 * which of them matched, so differing responses stand out.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PMatcherRow from './PMatcherRow.vue'
import type { AttackDraftState } from '@/composables/useAttackDraft'
import { matcherOfKind, nextMatcherId } from '@/utils/intruderMatchers'

interface Props {
  state: AttackDraftState
}

const props = defineProps<Props>()

function add(): void {
  const matchers = props.state.draft.matchers

  props.state.draft.matchers = [...matchers, { ...matcherOfKind('text'), id: nextMatcherId(matchers) }]
}

function remove(index: number): void {
  props.state.draft.matchers = props.state.draft.matchers.filter((_matcher, at) => at !== index)
}
</script>

<template>
  <section class="p-attack-matchers">
    <header>
      <h3>Matchers</h3>
      <button v-if="state.editable.value" type="button" @click="add"><PIcon name="plus" :size="12" /> Matcher</button>
    </header>

    <p v-if="!state.draft.matchers.length" class="p-attack-matchers__empty">
      Flag responses by status, length, text or time. Without matchers, sort results by length or status to spot the odd one.
    </p>

    <PMatcherRow
      v-for="(matcher, index) in state.draft.matchers"
      :key="index"
      v-model="state.draft.matchers[index]!"
      :disabled="!state.editable.value"
      @remove="remove(index)"
    />
  </section>
</template>

<style scoped>
.p-attack-matchers {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-attack-matchers header {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.p-attack-matchers h3 {
  margin: 0;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-attack-matchers header button {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-attack-matchers header button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-attack-matchers__empty {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
