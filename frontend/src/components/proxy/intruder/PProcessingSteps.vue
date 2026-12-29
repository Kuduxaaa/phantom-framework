<script setup lang="ts">
/**
 * Processing steps of a payload set as chips, applied in order to each
 * payload (never to the template): add from a menu, edit a step's value
 * in place, move it left or right, remove it.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { ProcessingStep } from '@/api/intruderTypes'
import { STEP_CHOICES, stepLabel } from '@/utils/intruderSteps'

interface Props {
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  disabled: false,
})

const steps = defineModel<ProcessingStep[]>({ required: true })

function add(step: ProcessingStep): void {
  steps.value = [...steps.value, JSON.parse(JSON.stringify(step))]
}

function remove(index: number): void {
  steps.value = steps.value.filter((_step, at) => at !== index)
}

function move(index: number, offset: number): void {
  const next = [...steps.value]
  const target = index + offset

  if (target < 0 || target >= next.length) {
    return
  }

  ;[next[index], next[target]] = [next[target]!, next[index]!]
  steps.value = next
}

function edit(index: number, field: string, value: string | boolean): void {
  steps.value = steps.value.map((step, at) => (at === index ? { ...step, [field]: value } as ProcessingStep : step))
}
</script>

<template>
  <div class="p-steps">
    <span v-for="(step, index) in steps" :key="index" class="p-steps__chip">
      <button v-if="!disabled && index" type="button" aria-label="Move earlier" @click="move(index, -1)">‹</button>
      <span>{{ stepLabel(step) }}</span>
      <input
        v-if="step.op === 'prefix' || step.op === 'suffix'"
        :value="step.value"
        :disabled="disabled"
        spellcheck="false"
        :aria-label="`${step.op} value`"
        @input="edit(index, 'value', ($event.target as HTMLInputElement).value)"
      />
      <template v-else-if="step.op === 'replace'">
        <input :value="step.find" :disabled="disabled" spellcheck="false" aria-label="Find" @input="edit(index, 'find', ($event.target as HTMLInputElement).value)" />
        <span>→</span>
        <input :value="step.replace" :disabled="disabled" spellcheck="false" aria-label="Replace with" @input="edit(index, 'replace', ($event.target as HTMLInputElement).value)" />
      </template>
      <button v-if="!disabled && index < steps.length - 1" type="button" aria-label="Move later" @click="move(index, 1)">›</button>
      <button v-if="!disabled" type="button" aria-label="Remove step" @click="remove(index)"><PIcon name="close" :size="10" /></button>
    </span>

    <DropdownMenu v-if="!disabled">
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-steps__add"><PIcon name="plus" :size="11" /> Step</button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" :side-offset="6" class="w-52">
        <DropdownMenuItem v-for="choice in STEP_CHOICES" :key="choice.label" @select="add(choice.step)">{{ choice.label }}</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>
</template>

<style scoped>
.p-steps {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.p-steps__chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 26px;
  padding: 0 4px 0 9px;
  border-radius: var(--r-1);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-steps__chip input {
  width: 72px;
  height: 20px;
  padding: 0 6px;
  border: 0;
  outline: none;
  border-radius: var(--r-1);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-steps__chip button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  border-radius: 50%;
  color: var(--fg-faint);
  position: relative;
}

.p-steps__chip button::after {
  content: '';
  position: absolute;
  inset: -3px -3px;
}

.p-steps__chip button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-steps__add {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  box-shadow: inset 0 0 0 1px dashed var(--line);
  outline: 1px dashed var(--line-strong);
  outline-offset: -1px;
}

.p-steps__add:hover {
  color: var(--fg);
}
</style>
