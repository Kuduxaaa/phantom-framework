<script setup lang="ts">
/**
 * Who works on a finding, or on the selected findings: a name with the
 * names already in use offered as suggestions. Enter or leaving the
 * field saves a changed name; an empty name unassigns. Escape puts the
 * saved name back.
 */

import { ref, useId, watch } from 'vue'

interface Props {
  value:        string | null
  names:        string[]
  disabled?:    boolean
  placeholder?: string
  label?:       string
}

const props = withDefaults(defineProps<Props>(), { disabled: false, placeholder: 'Unassigned', label: 'Assignee' })

const emit = defineEmits<{ save: [name: string | null] }>()

const listId = `assignees-${useId()}`
const draft = ref<string>(props.value ?? '')

watch(() => props.value, (value) => (draft.value = value ?? ''))

function commit(): void {
  const name = draft.value.trim()

  if (name !== (props.value ?? '')) {
    emit('save', name || null)
  }
}

function reset(event: KeyboardEvent): void {
  draft.value = props.value ?? ''
  ;(event.target as HTMLInputElement).blur()
}
</script>

<template>
  <span class="p-assignee">
    <input
      v-model="draft"
      type="text"
      maxlength="80"
      :list="listId"
      :placeholder="placeholder"
      :aria-label="label"
      :disabled="disabled"
      autocomplete="off"
      @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
      @keydown.esc.stop="reset"
      @blur="commit"
    />
    <datalist :id="listId">
      <option v-for="name in names" :key="name" :value="name" />
    </datalist>
  </span>
</template>

<style scoped>
.p-assignee input {
  width: 100%;
  height: 28px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font: inherit;
  font-size: 12.5px;
  color: var(--fg);
}

.p-assignee input::placeholder {
  color: var(--fg-faint);
}

.p-assignee input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}
</style>
