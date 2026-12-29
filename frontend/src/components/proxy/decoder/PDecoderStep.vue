<script setup lang="ts">
/**
 * One step of the decoder chain: its name, move and remove controls, and
 * its output, or the error that stopped the chain here. Steps after a
 * failing one wait, dimmed.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PDecoderValue from './PDecoderValue.vue'
import { useDecoderStore } from '@/stores/decoder'
import type { ChainStep, StepResult } from '@/utils/decoder/chain'
import { operation } from '@/utils/decoder/operations'

interface Props {
  step:   ChainStep
  index:  number
  total:  number
  result: StepResult | undefined
}

const props = defineProps<Props>()

const store = useDecoderStore()

const label = computed<string>(() => operation(props.step.op).label)
const waiting = computed<boolean>(() => !props.result || (!props.result.output && !props.result.error))
</script>

<template>
  <section class="p-dstep" :class="{ 'is-error': result?.error, 'is-waiting': waiting }">
    <header>
      <span class="p-dstep__index">{{ index + 1 }}</span>
      <span class="p-dstep__label">{{ label }}</span>
      <span class="p-dstep__spacer" />
      <button type="button" :disabled="index === 0" aria-label="Move up" title="Move up" @click="store.moveStep(step.key, -1)">
        <PIcon name="chevron-down" :size="13" class="is-up" />
      </button>
      <button type="button" :disabled="index === total - 1" aria-label="Move down" title="Move down" @click="store.moveStep(step.key, 1)">
        <PIcon name="chevron-down" :size="13" />
      </button>
      <button type="button" aria-label="Remove step" title="Remove" @click="store.removeStep(step.key)">
        <PIcon name="close" :size="13" />
      </button>
    </header>

    <p v-if="result?.error" class="p-dstep__error">{{ result.error }}</p>
    <PDecoderValue v-else-if="result?.output" :bytes="result.output" />
    <p v-else class="p-dstep__waiting">Waiting for the step above.</p>
  </section>
</template>

<style scoped>
.p-dstep {
  padding: 12px 14px 14px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  animation: p-dstep-in var(--dur) var(--ease-out);
  transition: opacity var(--dur) var(--ease);
}

.p-dstep.is-error {
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--err) 45%, transparent);
}

.p-dstep.is-waiting {
  opacity: 0.55;
}

.p-dstep header {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 6px;
}

.p-dstep__index {
  width: 20px;
  height: 20px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  background: var(--surface-3);
}

.p-dstep__label {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-dstep__spacer {
  flex: 1;
}

.p-dstep header button {
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-dstep header button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-dstep header button:disabled {
  opacity: 0.3;
}

.is-up {
  transform: rotate(180deg);
}

.p-dstep__error {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-dstep__waiting {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

@keyframes p-dstep-in {
  from {
    opacity: 0;
    transform: translateY(4px);
  }
}
</style>
