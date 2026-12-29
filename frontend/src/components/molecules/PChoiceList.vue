<script lang="ts">
export interface Choice<V extends string> {
  value:        V
  title:        string
  text:         string
  recommended?: boolean
  caution?:     boolean
}
</script>

<script setup lang="ts" generic="T extends string">
/**
 * A short list of mutually exclusive options, each with a title and one
 * line of explanation: a radio group styled as selectable rows. One
 * option can be marked recommended, and a cautionary option shows in
 * the error colour when chosen.
 */

import { t } from '@/i18n'

interface Props {
  choices:   Choice<T>[]
  label:     string
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  disabled: false,
})

const model = defineModel<T>({ required: true })
</script>

<template>
  <div class="p-choices" role="radiogroup" :aria-label="label">
    <label
      v-for="choice in choices"
      :key="choice.value"
      class="p-choice"
      :class="{ 'is-on': model === choice.value, 'is-caution': choice.caution }"
    >
      <input v-model="model" type="radio" :value="choice.value" :disabled="disabled" class="sr-only" />
      <span class="p-choice__dot" />
      <span class="p-choice__text">
        <strong>
          {{ choice.title }}
          <em v-if="choice.recommended">{{ t('shell.choice.recommended') }}</em>
        </strong>
        <span>{{ choice.text }}</span>
      </span>
    </label>
  </div>
</template>

<style scoped>
.p-choices {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0 -12px;
}

.p-choice {
  position: relative;
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  cursor: pointer;
  transition:
    box-shadow var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-choice:hover {
  background: var(--hover);
}

.p-choice:focus-within {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-choice.is-on {
  background: var(--fill-1);
}

.p-choice__dot {
  position: relative;
  width: 16px;
  height: 16px;
  flex-shrink: 0;
  margin-top: 1px;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1.5px var(--fg-faint);
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-choice__dot::after {
  content: '';
  position: absolute;
  inset: 4px;
  border-radius: 50%;
  background: var(--fg);
  transform: scale(0);
  transition: transform var(--dur) var(--ease-out);
}

.p-choice.is-on .p-choice__dot {
  box-shadow: inset 0 0 0 1.5px var(--fg);
}

.p-choice.is-on .p-choice__dot::after {
  transform: scale(1);
}

.p-choice.is-on.is-caution .p-choice__dot {
  box-shadow: inset 0 0 0 1.5px var(--err);
}

.p-choice.is-on.is-caution .p-choice__dot::after {
  background: var(--err);
}

.p-choice__text {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.p-choice__text strong {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-choice__text em {
  font-size: var(--t-sm);
  font-style: normal;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-choice__text > span {
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
}
</style>
