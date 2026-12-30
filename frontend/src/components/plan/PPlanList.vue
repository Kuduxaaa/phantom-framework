<script setup lang="ts">
/**
 * Operation plans as a list: what each set out to do, where its status
 * stands and how many objectives are done. A row opens the plan.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import type { Plan } from '@/api/planTypes'
import { t } from '@/i18n'

interface Props {
  plans: Plan[]
}

defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

/**
 * How many objectives of a plan are completed.
 */
function done(plan: Plan): number {
  return (plan.objectives ?? []).filter((objective) => objective.status === 'completed').length
}

/**
 * Whether anything in the plan is being worked on now.
 */
function running(plan: Plan): boolean {
  return (plan.objectives ?? []).some((objective) => objective.status === 'active')
}
</script>

<template>
  <ul class="p-plans">
    <li v-for="plan in plans" :key="plan.id">
      <button type="button" @click="emit('open', plan.id)">
        <span class="p-plans__mark">
          <PRunningPulse v-if="running(plan)" />
          <i v-else aria-hidden="true" />
        </span>
        <strong>{{ plan.goal || t('plans.unnamed', { id: plan.id }) }}</strong>
        <span class="p-plans__facts">
          <span v-if="plan.target_id">{{ t('plans.target', { id: plan.target_id }) }}</span>
          <span>{{ t('plans.objectives', { done: done(plan), total: (plan.objectives ?? []).length }) }}</span>
          <span>{{ t('plans.revision', { n: plan.revision }) }}</span>
        </span>
        <PIcon class="p-plans__go" name="chevron-right" :size="13" />
      </button>
    </li>
  </ul>
</template>

<style scoped>
.p-plans {
  margin: 0;
  padding: 6px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
  list-style: none;
}

.p-plans button {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  height: 44px;
  padding: 0 12px;
  border-radius: calc(var(--r-4) - 6px);
  font-size: 13.5px;
  font-variant-numeric: tabular-nums;
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-plans button:hover {
  background: var(--hover);
}

.p-plans button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-plans__mark {
  display: grid;
  flex-shrink: 0;
  place-items: center;
  width: 12px;
}

.p-plans__mark i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.p-plans strong {
  overflow: hidden;
  flex: 1;
  min-width: 0;
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-plans__facts {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 18px;
  font-size: 13px;
  color: var(--fg-faint);
  white-space: nowrap;
}

.p-plans__go {
  flex-shrink: 0;
  color: var(--fg-faint);
}

@media (max-width: 639.98px) {
  .p-plans__facts span:not(:nth-child(2)) {
    display: none;
  }
}
</style>
