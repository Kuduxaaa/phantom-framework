<script setup lang="ts">
/**
 * A titled part that opens and closes; its content is made only once
 * opened. `count` stands beside the title, `v-model:open` binds it.
 */

import PIcon from './PIcon.vue'

interface Props {
  title:  string
  count?: number
  hint?:  string
}

defineProps<Props>()

const open = defineModel<boolean>('open', { default: false })
</script>

<template>
  <section class="p-disclosure">
    <button type="button" :aria-expanded="open" @click="open = !open">
      <PIcon name="chevron-right" :size="12" />
      {{ title }}
      <span v-if="count !== undefined">{{ count }}</span>
      <span v-if="hint">{{ hint }}</span>
    </button>
    <div v-if="open" class="p-disclosure__body"><slot /></div>
  </section>
</template>

<style scoped>
.p-disclosure > button {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  min-height: 32px;
  font-size: var(--t-base);
  font-weight: 500;
  text-align: left;
  color: var(--fg);
}

.p-disclosure > button span {
  font-size: var(--t-base);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-disclosure > button svg {
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-disclosure > button[aria-expanded='true'] svg {
  transform: rotate(90deg);
}

.p-disclosure__body {
  padding: 12px 0 4px;
}
</style>
