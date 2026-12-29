<script setup lang="ts">
/**
 * The decoder's chain view: the input, each step with its output, the
 * suggestions for the next step and the actions on the final output.
 */

import PDecoderAddStep from './PDecoderAddStep.vue'
import PDecoderOutputActions from './PDecoderOutputActions.vue'
import PDecoderStep from './PDecoderStep.vue'
import { useDecoderChain } from '@/composables/useDecoderChain'
import { useDecoderStore } from '@/stores/decoder'
import { strictText } from '@/utils/decoder/bytes'

const store = useDecoderStore()

const { results, last, suggestions, inputBytes } = useDecoderChain()
</script>

<template>
  <div class="p-dchain">
    <section class="p-dchain__input">
      <label for="p-decoder-input">Input</label>
      <textarea
        id="p-decoder-input"
        v-model="store.input"
        spellcheck="false"
        autocomplete="off"
        placeholder="Paste a value, or select text in any request and choose Send to Decoder"
      />
      <span class="p-dchain__size">{{ inputBytes.length.toLocaleString() }} B</span>
    </section>

    <TransitionGroup name="p-dchain-step" tag="div" class="p-dchain__steps">
      <PDecoderStep
        v-for="(step, index) in store.steps"
        :key="step.key"
        :step="step"
        :index="index"
        :total="store.steps.length"
        :result="results[index]"
      />
    </TransitionGroup>

    <div class="p-dchain__next">
      <PDecoderAddStep :suggestions="suggestions" :last-text="last ? strictText(last) : null" />
      <span class="p-dchain__spacer" />
      <PDecoderOutputActions v-if="last && store.steps.length" :bytes="last" />
    </div>
  </div>
</template>

<style scoped>
.p-dchain {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-dchain__input {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-dchain__input label {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-dchain__input textarea {
  min-height: 120px;
  padding: 12px 14px 22px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  resize: vertical;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-dchain__input textarea:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-dchain__input textarea::placeholder {
  font-family: var(--font-sans, inherit);
  color: var(--fg-faint);
}

.p-dchain__size {
  position: absolute;
  right: 12px;
  bottom: 8px;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-dchain__steps {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-dchain__next {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
}

.p-dchain__spacer {
  flex: 1;
}

.p-dchain-step-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-dchain-step-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

.p-dchain-step-move {
  transition: transform var(--dur) var(--ease-out);
}
</style>
