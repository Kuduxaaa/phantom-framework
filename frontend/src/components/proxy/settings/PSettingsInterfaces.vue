<script setup lang="ts">
/**
 * Radio list of the interfaces the proxy can listen on, bound to the
 * chosen address with `v-model`. Non-loopback interfaces carry a Network
 * tag.
 */

import type { ProxyInterface } from '@/api/types'
import { isLoopback } from '@/composables/useProxySettingsForm'

interface Props {
  interfaces: ProxyInterface[]
  disabled:   boolean
}

defineProps<Props>()

const host = defineModel<string>({ required: true })
</script>

<template>
  <div class="p-settings-interfaces" role="radiogroup" aria-label="Listening interface">
    <button
      v-for="item in interfaces"
      :key="item.address"
      type="button"
      role="radio"
      class="p-settings-interfaces__option"
      :class="{ 'is-on': host === item.address }"
      :aria-checked="host === item.address"
      :disabled="disabled"
      @click="host = item.address"
    >
      <span class="p-settings-interfaces__radio" />
      <span class="p-settings-interfaces__text">
        <strong>{{ item.label }}</strong>
        <code>{{ item.address }}</code>
      </span>
      <span v-if="!isLoopback(item.address)" class="p-settings-interfaces__tag">Network</span>
    </button>
  </div>
</template>

<style scoped>
.p-settings-interfaces {
  display: grid;
  gap: 2px;
  margin-inline: -12px;
}

.p-settings-interfaces__option {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 40px;
  padding: 6px 12px;
  border-radius: var(--r-2);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-settings-interfaces__option:hover:not(:disabled) {
  background: var(--hover);
}

.p-settings-interfaces__option:disabled {
  cursor: default;
  opacity: 0.7;
}

.p-settings-interfaces__radio {
  position: relative;
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1.5px var(--line-strong);
  transition: box-shadow var(--dur) var(--ease);
}

.p-settings-interfaces__radio::after {
  content: '';
  position: absolute;
  inset: 4px;
  border-radius: 50%;
  background: var(--fg);
  transform: scale(0);
  transition: transform var(--dur) var(--ease-out);
}

.is-on .p-settings-interfaces__radio {
  box-shadow: inset 0 0 0 1.5px var(--fg);
}

.is-on .p-settings-interfaces__radio::after {
  transform: scale(1);
}

.p-settings-interfaces__text {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0 10px;
}

.p-settings-interfaces__text strong {
  font-size: var(--t-base);
  font-weight: 500;
  line-height: 1.35;
  color: var(--fg);
  text-wrap: pretty;
}

.p-settings-interfaces__text code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-settings-interfaces__tag {
  flex-shrink: 0;
  font-size: var(--t-sm);
  color: var(--warn);
}
</style>
