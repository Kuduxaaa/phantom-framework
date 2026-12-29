<script setup lang="ts">
/**
 * Session label of the proxy header: the account or role the browser is
 * signed in as ("admin", "guest"). Every flow captured while it is set
 * carries it, and `label:` in the history search finds them. Enter or
 * leaving the field applies it, Escape restores the current one, and an
 * empty field stops labelling. The backend keeps it in memory only, so
 * a restart starts unlabelled.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { proxyApi } from '@/api/resources'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'

const proxy = useProxyStore()
const ui = useUiStore()

const current = computed<string>(() => proxy.status?.session_label ?? '')
const draft = ref<string>(current.value)
const emit = defineEmits<{ done: [] }>()

const field = ref<HTMLInputElement | null>(null)
const saving = ref<boolean>(false)

watch(current, (value) => (draft.value = value))

async function apply(): Promise<void> {
  const next = draft.value.trim()

  if (next === current.value || saving.value) {
    draft.value = current.value

    return
  }

  saving.value = true

  try {
    proxy.status = await proxyApi.sessionLabel(next || null)
  } catch (error) {
    draft.value = current.value
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

defineExpose({ focus: () => field.value?.focus() })
</script>

<template>
  <label class="p-session-label" :class="{ 'is-set': current }" title="Session label: every request captured now is labelled with the account or role the browser is signed in as. Search with label:">
    <PIcon name="tag" :size="12" />
    <input
      ref="field"
      v-model="draft"
      type="text"
      maxlength="64"
      spellcheck="false"
      placeholder="Session label"
      aria-label="Session label for captured traffic"
      :disabled="!proxy.status"
      @keydown.enter.prevent="($event.target as HTMLInputElement).blur()"
      @keydown.esc.prevent="draft = current; ($event.target as HTMLInputElement).blur()"
      @blur="apply().then(() => emit('done'))"
    />
  </label>
</template>

<style scoped>
.p-session-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 10px;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-session-label.is-set {
  color: var(--fg);
}

.p-session-label:hover {
  background: var(--hover);
}

.p-session-label:focus-within {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-session-label input {
  width: 100px;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-session-label input::placeholder {
  color: var(--fg-faint);
}
</style>
