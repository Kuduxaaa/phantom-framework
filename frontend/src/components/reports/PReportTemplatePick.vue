<script setup lang="ts">
/**
 * Step one of a new report: the templates as a radio group, each
 * with what it is for and the sections it starts with. Arrows move the
 * choice, Enter or a double click continues.
 */

import { nextTick, ref } from 'vue'
import type { ReportTemplate, ReportTemplateName } from '@/api/reportTypes'

interface Props {
  templates: ReportTemplate[]
}

const props = defineProps<Props>()

const model = defineModel<ReportTemplateName>({ required: true })

const emit = defineEmits<{ confirm: [] }>()

const group = ref<HTMLElement | null>(null)

/**
 * The sections a template starts with, in order.
 */
function outline(template: ReportTemplate): string {
  return template.sections.filter((section) => section.included).map((section) => section.title).join(', ')
}

async function move(delta: number): Promise<void> {
  const index = props.templates.findIndex((template) => template.name === model.value)
  const next = props.templates[(index + delta + props.templates.length) % props.templates.length]

  if (next) {
    model.value = next.name
    await nextTick()
    group.value?.querySelector<HTMLElement>('[aria-checked="true"]')?.focus()
  }
}
</script>

<template>
  <div
    ref="group"
    class="p-template-pick"
    role="radiogroup"
    aria-label="Template"
    @keydown.down.prevent="move(1)"
    @keydown.right.prevent="move(1)"
    @keydown.up.prevent="move(-1)"
    @keydown.left.prevent="move(-1)"
  >
    <p v-if="!templates.length" class="p-template-pick__empty">Loading templates…</p>

    <button
      v-for="template in templates"
      :key="template.name"
      type="button"
      role="radio"
      class="p-template-pick__card"
      :class="{ 'is-on': model === template.name }"
      :aria-checked="model === template.name"
      :tabindex="model === template.name ? 0 : -1"
      @click="model = template.name"
      @dblclick="emit('confirm')"
      @keydown.enter.prevent="emit('confirm')"
    >
      <strong>{{ template.title }}</strong>
      <span>{{ template.description }}</span>
      <small>{{ outline(template) }}</small>
    </button>
  </div>
</template>

<style scoped>
.p-template-pick {
  display: grid;
  gap: 6px;
}

.p-template-pick__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-template-pick__card {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 14px 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
  line-height: 1.5;
  text-align: left;
  color: var(--fg-subtle);
  transition:
    background-color var(--dur-fast) var(--ease),
    box-shadow var(--dur-fast) var(--ease);
}

.p-template-pick__card:hover {
  background: var(--hover);
}

.p-template-pick__card.is-on {
  background: var(--selected);
  box-shadow: inset 0 0 0 1px var(--fg-faint);
}

.p-template-pick__card:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-template-pick__card strong {
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-template-pick__card small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
