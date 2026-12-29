<script setup lang="ts">
/**
 * Three first things to ask, under the composer until the first
 * conversation exists. A click writes it into the composer, so the user
 * reads it and sends it.
 */

import { computed } from 'vue'
import { t } from '@/i18n'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useTargetsStore } from '@/stores/targets'

const composer = useAgentComposerStore()
const targets = useTargetsStore()

const domain = computed<string>(() => targets.newest?.identifier ?? '')

const ideas = computed<string[]>(() => [
  domain.value ? t('agent.first.plan', { domain: domain.value }) : t('agent.first.target'),
  t('agent.first.traffic'),
  t('agent.first.abilities'),
])

function use(text: string): void {
  composer.setText(text)
  composer.focusTick += 1
}
</script>

<template>
  <ul class="p-first" :aria-label="t('agent.first.label')">
    <li v-for="idea in ideas" :key="idea"><button type="button" @click="use(idea)">{{ idea }}</button></li>
  </ul>
</template>

<style scoped>
.p-first {
  width: 100%;
  max-width: 728px;
  margin: 10px auto 0;
  padding: 0 24px;
  list-style: none;
}

.p-first button {
  width: 100%;
  padding: 10px 14px;
  border-radius: var(--r-3);
  text-align: left;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-first button:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-first button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

@media (max-width: 639.98px) {
  .p-first {
    padding: 0 10px;
  }
}
</style>
