<script setup lang="ts">
/**
 * The backend's estimate of the attack: how many requests it sends and
 * roughly how long that takes, warnings, the quota, and every problem
 * that keeps it from starting. Shown live while the draft is edited.
 */

import type { AttackDraftState } from '@/composables/useAttackDraft'
import { estimateLine } from '@/utils/intruder'

interface Props {
  state: AttackDraftState
}

defineProps<Props>()
</script>

<template>
  <section class="p-attack-estimate" :class="{ 'is-blocked': state.estimate.value && !state.estimate.value.can_start }">
    <div v-if="state.estimate.value" class="p-attack-estimate__line">
      <strong>{{ estimateLine(state.estimate.value) }}</strong>
      <span>Quota {{ state.estimate.value.quota.max_requests.toLocaleString() }} requests</span>
    </div>

    <div v-else class="p-attack-estimate__line"><span class="phantom-skeleton p-attack-estimate__skeleton" aria-hidden="true" /></div>

    <ul v-if="state.estimate.value?.problems.length" class="p-attack-estimate__problems">
      <li v-for="problem in state.estimate.value.problems" :key="problem">{{ problem }}</li>
    </ul>

    <ul v-if="state.estimate.value?.warnings.length" class="p-attack-estimate__warnings">
      <li v-for="warning in state.estimate.value.warnings" :key="warning">{{ warning }}</li>
    </ul>

    <p v-if="state.estimate.value?.baseline" class="p-attack-estimate__note">The original request is sent first, as the "Original" row to compare against.</p>

    <p v-if="state.saveState.value === 'error'" class="p-attack-estimate__save">Not saved: {{ state.saveError.value }}</p>
  </section>
</template>

<style scoped>
.p-attack-estimate {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: color-mix(in srgb, var(--ok) 6%, var(--surface-3));
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-attack-estimate.is-blocked {
  background: color-mix(in srgb, var(--warn) 7%, var(--surface-3));
}

.p-attack-estimate__line {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
}

.p-attack-estimate__line strong {
  font-family: var(--font-display);
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-attack-estimate__line span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-attack-estimate__skeleton {
  width: 180px;
  height: 18px;
  border-radius: var(--r-1);
}

.p-attack-estimate__note {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-attack-estimate__problems,
.p-attack-estimate__warnings {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding-left: 16px;
  font-size: var(--t-base);
  line-height: 1.45;
}

.p-attack-estimate__problems {
  color: var(--warn);
}

.p-attack-estimate__warnings {
  color: var(--fg-subtle);
}

.p-attack-estimate__save {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--err);
}
</style>
