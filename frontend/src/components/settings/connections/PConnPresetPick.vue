<script setup lang="ts">
/**
 * Preset choice above a grant matrix, bound to the grants with
 * `v-model`: picking a preset replaces the grants, and editing the
 * matrix by hand shows "Custom". Cards sit in an even grid of two or
 * three equal columns; the chosen one carries a filled radio mark.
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

    <div class="p-presets__item is-custom" :class="{ 'is-on': current === null }" aria-live="polite">
      <strong><i aria-hidden="true" />{{ t('connections.grants.presets.custom') }}</strong>
      <span>{{ current === null ? t('connections.grants.presets.customOn') : t('connections.grants.presets.customOff') }}</span>
    </div>
  </div>
</template>

<style scoped>
.p-presets {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(max(180px, calc((100% - 16px) / 3)), 1fr));
  gap: 8px;
}

.p-presets__item {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 12px;
  border-radius: var(--r-2);
  box-shadow: inset 0 0 0 1px var(--line);
  text-align: left;
  transition: box-shadow var(--dur-fast) var(--ease), background var(--dur-fast) var(--ease);
}

button.p-presets__item:hover:not(:disabled) {
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-presets__item.is-on {
  background: var(--selected);
  box-shadow: inset 0 0 0 1px var(--accent-strong);
}

.p-presets__item strong {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-presets__item strong i {
  flex-shrink: 0;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-presets__item.is-on strong i {
  box-shadow: inset 0 0 0 3.5px var(--accent);
}

.p-presets__item span {
  padding-left: 20px;
  font-size: 11.5px;
  line-height: 1.45;
  color: var(--fg-faint);
}

.p-presets__item.is-custom {
  box-shadow: inset 0 0 0 1px var(--line-soft);
}

.p-presets__item.is-custom.is-on {
  box-shadow: inset 0 0 0 1px var(--accent-strong);
}

.p-presets__item:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}
</style>
