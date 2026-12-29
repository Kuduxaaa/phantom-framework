<script setup lang="ts">
/**
 * Port stepper: a numeric input between − and + buttons, bound with
 * `v-model`. The buttons step by one and keep the port within 1–65535.
 */

interface Props {
  disabled: boolean
}

defineProps<Props>()

const port = defineModel<number>({ required: true })

function step(delta: number): void {
  port.value = Math.min(65535, Math.max(1, (Number.isFinite(port.value) ? port.value : 8080) + delta))
}
</script>

<template>
  <div class="p-settings-port">
    <button type="button" aria-label="Decrease port" :disabled="disabled" @click="step(-1)">−</button>
    <input
      v-model.number="port"
      type="number"
      min="1"
      max="65535"
      inputmode="numeric"
      aria-label="Port"
      :disabled="disabled"
    />
    <button type="button" aria-label="Increase port" :disabled="disabled" @click="step(1)">+</button>
  </div>
</template>

<style scoped>
.p-settings-port {
  display: inline-flex;
  align-items: center;
  width: 180px;
  height: 40px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-settings-port:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-settings-port button {
  width: 40px;
  height: 100%;
  font-size: var(--t-lg);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-settings-port button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-settings-port input {
  flex: 1;
  min-width: 0;
  height: 100%;
  border: 0;
  outline: none;
  background: transparent;
  text-align: center;
  font-family: var(--font-mono);
  font-size: var(--t-md);
  color: var(--fg);
  appearance: textfield;
}

.p-settings-port input::-webkit-inner-spin-button,
.p-settings-port input::-webkit-outer-spin-button {
  appearance: none;
  margin: 0;
}
</style>
