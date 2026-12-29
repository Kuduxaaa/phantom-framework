<script setup lang="ts">
/**
 * The attack's configuration: the request template on the left, then
 * the estimate, payloads, matchers and options on the right. A draft
 * saves itself as you edit; once an attack ran it is shown read-only,
 * with a way to start a new draft from it.
 */

import type { AttackDraftState } from '@/composables/useAttackDraft'
import PAttackEstimate from './PAttackEstimate.vue'
import PAttackMatchers from './PAttackMatchers.vue'
import PAttackOptions from './PAttackOptions.vue'
import PAttackPayloads from './PAttackPayloads.vue'
import PAttackTemplate from './PAttackTemplate.vue'

interface Props {
  state: AttackDraftState
}

defineProps<Props>()

const emit = defineEmits<{ copy: [] }>()
</script>

<template>
  <div class="p-attack-setup">
    <div class="p-attack-setup__left">
      <PAttackTemplate :state="state" />
    </div>

    <div class="p-attack-setup__right">
      <div v-if="!state.editable.value" class="p-attack-setup__locked">
        This attack already ran, so its setup is fixed.
        <button type="button" @click="emit('copy')">New draft from this</button>
      </div>

      <PAttackEstimate v-if="state.editable.value" :state="state" />
      <PAttackPayloads :state="state" />
      <PAttackMatchers :state="state" />
      <PAttackOptions :state="state" />
    </div>
  </div>
</template>

<style scoped>
.p-attack-setup {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: minmax(0, 1.1fr) minmax(320px, 1fr);
  gap: 20px;
  padding: 16px 20px 24px;
  overflow: auto;
}

.p-attack-setup__left {
  display: flex;
  flex-direction: column;
  min-height: 0;
}

.p-attack-setup__right {
  display: flex;
  flex-direction: column;
  gap: 22px;
  min-width: 0;
}

.p-attack-setup__locked {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-attack-setup__locked button {
  flex-shrink: 0;
  white-space: nowrap;
  height: 28px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--bg);
  background: var(--fg);
}

@media (max-width: 1100px) {
  .p-attack-setup {
    grid-template-columns: minmax(0, 1fr);
    grid-auto-rows: auto;
    align-content: start;
  }

  .p-attack-setup__left {
    height: clamp(280px, 48vh, 520px);
  }
}

@media (max-width: 639.98px) {
  .p-attack-setup {
    padding: 12px 12px 24px;
  }
}
</style>
