<script setup lang="ts">
/**
 * What the Intercept pane shows while nothing is held: the load error with
 * a retry, or a beacon explaining whether interception is waiting for
 * traffic or off, with a control to turn it on or off.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useInterceptStore } from '@/stores/intercept'
import { holdingLabel } from '@/utils/interceptQueue'

const emit = defineEmits<{ toggle: [] }>()

const intercept = useInterceptStore()

const holding = computed<string>(() => holdingLabel(intercept.options))
const action = computed<string>(() => (intercept.enabled ? 'Turn intercept off' : 'Turn intercept on'))
</script>

<template>
  <div v-if="intercept.loadError" class="p-intercept__empty">
    <p>{{ intercept.loadError }}</p>
    <PButton variant="ghost" @click="intercept.load()">Try again</PButton>
  </div>

  <div v-else class="p-intercept__empty">
    <button
      type="button"
      class="p-intercept__beacon"
      :class="{ 'is-on': intercept.enabled }"
      :disabled="!intercept.options"
      :aria-label="action"
      @click="emit('toggle')"
    >
      <PIcon :name="intercept.enabled ? 'pause' : 'play'" :size="20" />
    </button>

    <h2>{{ intercept.enabled ? 'Waiting for traffic' : 'Intercept is off' }}</h2>

    <p v-if="intercept.enabled">
      {{ holding }}. Each one stops here until you forward or drop it, or for
      {{ Math.round((intercept.options?.timeout ?? 300) / 60) }} minutes, after which it continues unchanged.
    </p>
    <p v-else>
      Traffic flows straight through. Turn intercept on to stop requests or responses mid-flight
      and edit them before they continue. Capture keeps running either way.
    </p>

    <PButton :variant="intercept.enabled ? 'ghost' : 'accent'" :disabled="!intercept.options" @click="emit('toggle')">
      {{ action }}
    </PButton>
  </div>
</template>

<style scoped>
.p-intercept__empty {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 12px;
  padding: 40px;
  text-align: center;
}

.p-intercept__empty h2 {
  margin: 6px 0 0;
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 600;
}

.p-intercept__empty p {
  max-width: 440px;
  margin: 0 0 8px;
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg-subtle);
  text-wrap: pretty;
}

.p-intercept__beacon {
  position: relative;
  width: 56px;
  height: 56px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-intercept__beacon:hover:not(:disabled) {
  color: var(--fg);
}

.p-intercept__beacon.is-on {
  color: var(--fg);
  background: var(--accent-soft);
  box-shadow: inset 0 0 0 1px var(--accent-strong);
}

.p-intercept__beacon.is-on::after {
  content: '';
  position: absolute;
  inset: -6px;
  border-radius: 50%;
  border: 1px solid var(--accent);
  pointer-events: none;
  animation: p-intercept-ping 2.4s var(--ease-out) infinite;
}

@keyframes p-intercept-ping {
  0% {
    transform: scale(0.85);
    opacity: 0.7;
  }

  100% {
    transform: scale(1.35);
    opacity: 0;
  }
}
</style>
