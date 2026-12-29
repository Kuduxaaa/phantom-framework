<script setup lang="ts">
/**
 * A setting as one row: title and explanation on the left, a switch on
 * the right, and optional details under it (a default slot).
 */

import PToggle from '@/components/atoms/PToggle.vue'

interface Props {
  title:     string
  text:      string
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  disabled: false,
})

const value = defineModel<boolean>({ required: true })
</script>

<template>
  <div class="p-setting-row">
    <div class="p-setting-row__main">
      <div class="p-setting-row__text">
        <strong>{{ title }}</strong>
        <span>{{ text }}</span>
      </div>
      <PToggle v-model="value" :disabled="disabled" :aria-label="title" />
    </div>

    <slot />
  </div>
</template>

<style scoped>
.p-setting-row {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-setting-row__main {
  display: flex;
  align-items: center;
  gap: 16px;
}

.p-setting-row__text {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-setting-row__text strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-setting-row__text span {
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
