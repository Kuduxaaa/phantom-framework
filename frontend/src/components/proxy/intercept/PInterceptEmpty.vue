<script setup lang="ts">
/**
 * What the Intercept pane shows while nothing is held: the load error with
 * a retry, or whether interception is waiting for traffic or off, with a
 * control to turn it on or off.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import { useInterceptStore } from '@/stores/intercept'
import { holdingLabel } from '@/utils/interceptQueue'

const emit = defineEmits<{ toggle: [] }>()

const intercept = useInterceptStore()

const hint = computed<string>(() => {
  const { enabled, options } = intercept

  return enabled
    ? `${holdingLabel(options)}. Each one waits until you forward or drop it, or for ${Math.round((options?.timeout ?? 300) / 60)} minutes.`
    : 'Turn it on to stop requests or responses and edit them before they continue. Capture runs either way.'
})
</script>

<template>
  <div v-if="intercept.loadError" class="p-intercept__empty">
    <p>{{ intercept.loadError }}</p>
    <PButton variant="ghost" @click="intercept.load()">Try again</PButton>
  </div>

  <PEmptyTorii v-else :title="intercept.enabled ? 'Waiting for traffic' : 'Intercept is off'" :hint="hint">
    <template #action>
      <PButton :variant="intercept.enabled ? 'secondary' : 'accent'" :disabled="!intercept.options" @click="emit('toggle')">{{ intercept.enabled ? 'Turn intercept off' : 'Turn intercept on' }}</PButton>
    </template>
  </PEmptyTorii>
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
  font-size: var(--t-base);
  text-align: center;
  color: var(--fg-subtle);
}

.p-intercept__empty p {
  margin: 0;
}
</style>
