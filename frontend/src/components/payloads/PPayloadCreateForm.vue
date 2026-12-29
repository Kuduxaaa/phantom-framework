<script setup lang="ts">
/**
 * Inline form in the payload sidebar that creates a list and opens it. Escape or an empty name
 * closes it.
 */

import { onMounted, ref } from 'vue'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { usePayloadsStore } from '@/stores/payloads'

const emit = defineEmits<{ close: [] }>()

const store = usePayloadsStore()
const actions = usePayloadActions()

const name = ref<string>('')
const input = ref<HTMLInputElement | null>(null)

onMounted(() => input.value?.focus())

function cancel(): void {
  name.value = ''
  emit('close')
}

async function create(): Promise<void> {
  const value = name.value.trim()

  if (!value) {
    return cancel()
  }

  const created = await actions.create({ name: value }, false)

  if (created) {
    cancel()
    await store.open(created.id)
  }
}
</script>

<template>
  <form class="p-payside__create" @submit.prevent="create" @keydown.esc="cancel">
    <input ref="input" v-model="name" type="text" placeholder="Collection name" aria-label="Collection name" maxlength="120" />
    <div class="p-payside__create-row">
      <span class="p-payside__spacer" />
      <button type="submit" class="p-payside__create-go" :disabled="!name.trim()">Create</button>
    </div>
  </form>
</template>

<style scoped>
.p-payside__create input {
  flex: 1;
  min-width: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-payside__create {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  animation: p-payside-in var(--dur) var(--ease-out);
}

.p-payside__create input {
  height: 28px;
  font-size: var(--t-base);
}

.p-payside__create-row {
  display: flex;
  align-items: center;
  gap: 4px;
}

.p-payside__spacer {
  flex: 1;
}

.p-payside__scope {
  height: 24px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-payside__scope.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-payside__create-go {
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--bg);
  background: var(--fg);
}

.p-payside__create-go:disabled {
  opacity: 0.35;
}

@keyframes p-payside-in {
  from {
    opacity: 0;
    transform: translateY(-4px);
  }
}
</style>
