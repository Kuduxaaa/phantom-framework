<script setup lang="ts">
/**
 * "Allowed without asking" of a model provider, bound with `v-model`:
 * one switch per granted action beyond reading, with Select all and
 * Deselect all. Reading never asks; anything else, destructive calls
 * included, waits for Approve or Deny in the conversation unless it is
 * switched on here.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import type { Grants } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { actionLabel, RESOURCE_LABELS, type ResourceKey } from '@/utils/connections/grants'
import { askingGrants } from '@/utils/connections/providers'
import '../connections/connections.css'
import '../connections/providers/providers.css'
import './ai.css'

interface Props {
  grants: Grants
}

const props = defineProps<Props>()

const model = defineModel<string[]>({ required: true })

const choices = computed<string[]>(() => askingGrants(props.grants))
const allOn = computed<boolean>(() => choices.value.length > 0 && choices.value.every((key) => model.value.includes(key)))

/**
 * Words for one `resource.action`.
 */
function label(key: string): string {
  const [resource, action] = key.split('.') as [ResourceKey, string]

  return `${actionLabel(action).toLowerCase()} ${RESOURCE_LABELS[resource]?.label.toLowerCase() ?? resource}`
}

/**
 * Allow or stop allowing one grant without asking.
 */
function flip(key: string, on: boolean): void {
  const rest = model.value.filter((item) => item !== key)

  model.value = on ? [...rest, key].sort() : rest
}
</script>

<template>
  <section class="p-composer-section">
    <header class="p-composer-section__head p-ai-split-head">
      <div>
        <p class="p-composer-section__hint">{{ t('ai.autoApprove.hint') }}</p>
      </div>

      <div v-if="choices.length" class="p-conn-actions">
        <PButton variant="ghost" size="sm" :disabled="allOn" @click="model = [...choices]">{{ t('ai.autoApprove.selectAll') }}</PButton>
        <PButton variant="ghost" size="sm" :disabled="!model.length" @click="model = []">{{ t('ai.autoApprove.deselectAll') }}</PButton>
      </div>
    </header>

    <div v-if="choices.length" class="p-prov-switches" role="group" :aria-label="t('ai.autoApprove.title')">
      <label v-for="key in choices" :key="key" class="p-prov-switch" :class="{ 'is-risky': key.endsWith('.delete') || key.startsWith('testing.') || key.endsWith('.export') }">
        <span><code>{{ key }}</code> · {{ label(key) }}</span>
        <PToggle :model-value="model.includes(key)" :aria-label="t('ai.autoApprove.allow', { key })" @update:model-value="(value: boolean) => flip(key, value)" />
      </label>
    </div>

    <p v-else class="p-conn-meta">{{ t('ai.autoApprove.nothing') }}</p>
  </section>
</template>
