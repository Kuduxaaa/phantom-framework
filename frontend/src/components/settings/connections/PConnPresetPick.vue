<script setup lang="ts">
/**
 * Preset choice above a grant matrix, bound to the grants with
 * `v-model`: picking a preset replaces the grants, and editing the
 * matrix by hand adds "Custom" to the list; the chosen one carries a
 * filled radio mark.
 */

import { computed } from 'vue'
import type { Grants, Preset } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { matchPreset, normalize, presetDescription, presetLabel } from '@/utils/connections/grants'

interface Props {
  presets:   Preset[]
  disabled?: boolean
}

const props = withDefaults(defineProps<Props>(), { disabled: false })

const model = defineModel<Grants>({ required: true })

const current = computed<string | null>(() => matchPreset(model.value, props.presets)?.key ?? null)
</script>

<template>
  <div class="p-presets" role="radiogroup" :aria-label="t('connections.grants.presets.label')">
    <button
      v-for="preset in presets"
      :key="preset.key"
      type="button"
      role="radio"
      class="p-presets__item"
      :class="{ 'is-on': current === preset.key }"
      :aria-checked="current === preset.key"
      :disabled="disabled"
      @click="model = normalize(preset.grants)"
    >
      <strong><i aria-hidden="true" />{{ presetLabel(preset) }}</strong>
      <span>{{ presetDescription(preset) }}</span>
    </button>

    <div v-if="current === null" class="p-presets__item is-on" aria-live="polite">
      <strong><i aria-hidden="true" />{{ t('connections.grants.presets.custom') }}</strong>
      <span>{{ t('connections.grants.presets.customOn') }}</span>
    </div>
  </div>
</template>

<style scoped>
.p-presets {
  display: flex;
  flex-direction: column;
  margin: 0 -10px;
}

.p-presets__item {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 10px;
  border-radius: var(--r-3);
  text-align: left;
  transition: background var(--dur-fast) var(--ease);
}

button.p-presets__item:hover:not(:disabled) {
  background: var(--hover);
}

.p-presets__item.is-on {
  background: var(--fill-1);
}

.p-presets__item strong {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-presets__item strong i {
  flex-shrink: 0;
  width: 14px;
  height: 14px;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1.5px var(--fg-faint);
}

.p-presets__item.is-on strong i {
  box-shadow: inset 0 0 0 1.5px var(--fg), inset 0 0 0 3.5px var(--surface);
  background: var(--fg);
}

.p-presets__item span {
  padding-left: 24px;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-presets__item:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
</style>
