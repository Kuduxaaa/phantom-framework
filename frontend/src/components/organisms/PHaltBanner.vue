<script setup lang="ts">
/**
 * Shown on every page while the emergency stop is on: since when, the
 * reason, what it stopped, and Resume. Nothing Phantom originates reaches
 * a target until it is lifted; capture and Intercept go on.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { useSafetyStore } from '@/stores/safety'
import { useUiStore } from '@/stores/ui'

const safety = useSafetyStore()
const ui = useUiStore()

const since = computed<string>(() => (safety.state?.since ? formatDateTime(new Date(safety.state.since)) : ''))

async function resume(): Promise<void> {
  try {
    await safety.resume()
    ui.notify(t('shell.halt.resumed'))
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <div v-if="safety.halted" class="p-halt" role="alert">
    <PIcon name="stop" :size="14" class="p-halt__icon" />
    <p>
      <strong>{{ t('shell.halt.title') }}</strong>
      <span>{{ t('shell.halt.since', { time: since }) }}</span>
      <span v-if="safety.state?.reason" class="p-halt__reason">“{{ safety.state.reason }}”</span>
      <span class="p-halt__hint">{{ t('shell.halt.hint') }}</span>
    </p>
    <PButton variant="secondary" size="sm" :disabled="safety.busy" @click="resume">{{ t('shell.halt.resume') }}</PButton>
  </div>
</template>

<style scoped>
.p-halt {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 7px 16px;
  background: color-mix(in srgb, var(--err) 12%, var(--bg));
  box-shadow: inset 0 -1px 0 color-mix(in srgb, var(--err) 40%, transparent);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-halt__icon {
  flex-shrink: 0;
  color: var(--err);
}

.p-halt p {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
  flex: 1;
  min-width: 0;
  margin: 0;
}

.p-halt strong {
  font-weight: 500;
  color: var(--err);
}

.p-halt__reason {
  color: var(--fg-muted);
}

.p-halt__hint {
  color: var(--fg-faint);
}
</style>
