<script setup lang="ts">
/**
 * The agent is on it: an agent turn with "Working", softly lit, and
 * the time since it took the message, until its next message arrives,
 * and Pause when its task can be paused (Stop is in the composer).
 * An external agent that stays silent for a while gets a hint: Claude
 * Code may be waiting in its own terminal for the user to allow a tool.
 * Announced once to assistive technology.
 */

import { useIntervalFn } from '@vueuse/core'
import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { t } from '@/i18n'
import { elapsedLabel, type Working } from '@/utils/agent/working'

interface Props {
  working:  Working
  name:     string
  external: boolean
  pausable: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ pause: [] }>()

const HINT_AFTER = 30_000

const now = ref<number>(Date.now())

useIntervalFn(() => { now.value = Date.now() }, 1000)

const elapsed = computed<string>(() => elapsedLabel(props.working.since, now.value))
const slow = computed<boolean>(() => props.external && now.value - (Date.parse(props.working.since ?? '') || now.value) > HINT_AFTER)
</script>

<template>
  <section class="p-tturn p-tturn--agent p-working" aria-live="polite">
    <div class="p-working__line" role="status">
      <span class="p-working__label">{{ t('agent.working.label') }}</span>
      <span v-if="elapsed" class="p-working__time">{{ elapsed }}</span>
      <button v-if="pausable" type="button" class="p-working__pause" :title="t('agent.task.pause')" :aria-label="t('agent.task.pauseLabel')" @click="emit('pause')"><PIcon name="pause" :size="12" /></button>
    </div>

    <p v-if="slow" class="p-working__hint">
      {{ t('agent.working.slow', { name }) }}
    </p>
  </section>
</template>

<style scoped>
.p-working__line {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-md);
  color: var(--fg-muted);
}

.p-working__time {
  font-family: var(--font-sans);
  font-size: var(--t-sm);
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}

.p-working__pause {
  width: 24px;
  height: 24px;
  display: grid;
  place-items: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
}

.p-working__pause:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-working__label {
  background: linear-gradient(90deg, var(--fg-faint) 35%, var(--fg) 50%, var(--fg-faint) 65%) 100% 0 / 300% 100%;
  background-clip: text;
  color: transparent;
  animation: p-working-sweep 2.2s linear infinite;
}

@keyframes p-working-sweep {
  to {
    background-position: 0 0;
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-working__label {
    animation: none;
    background: none;
    color: var(--fg-muted);
  }
}

.p-working__hint {
  margin: 6px 0 0;
  max-width: 520px;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
